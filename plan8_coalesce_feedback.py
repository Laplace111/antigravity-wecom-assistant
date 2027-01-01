"""Plan 8: Short-window burst notification coalescer & native WeCom feedback (👍/👎) loop.

Standard-library only helper module providing:
- Part A: Urgent bypass classifier, burst notification coalescer (with strict
  per-item privacy isolation and WeCom 4096-byte UTF-8 ceiling), and thread-safe
  per-bucket short-window aggregator with per-bucket flush serialization and
  clean shutdown barrier.
- Part B: Bounded thread-safe LRU/TTL feedback context store (fail-closed
  ownership verification), WeCom `feedback_event` callback extractor, 👎
  correction card builder, and strict command resolver for one-tap retry/refine.
"""
from __future__ import annotations

import contextlib
import logging
import math
import re
import threading
import time
import uuid
from collections import OrderedDict
from typing import Any, Callable, Iterator

from net_utils import redact_secrets, truncate_utf8_bytes
from transcript_parser import (
    build_reply_digest,
    get_status_icon,
    resolve_visible_event_fields,
)
from wecom_cards import (
    MAX_BUTTONS,
    MAX_DESC_CHARS,
    MAX_SUB_TITLE_CHARS,
    _build_button_card,
    clamp_button_text,
    clamp_text,
    encode_card_action,
)

__all__ = [
    "URGENT_EVENT_NAMES",
    "URGENT_STATUS_KEYWORDS",
    "INACCURATE_REASON_LABELS",
    "EXEC_DELIVERY_STATES",
    "ACTION_RECEIPT_STATES",
    "FEEDBACK_ID_RE",
    "FULL_CONV_ID_RE",
    "SHORT_CONV_ID_RE",
    "MAX_WINDOW_SEC",
    "MAX_COALESCED_MARKDOWN_BYTES",
    "normalize_delivery_state",
    "format_delivery_state_label",
    "normalize_action_receipt_state",
    "format_action_receipt_label",
    "build_receipt_line",
    "is_confirmed_terminal_receipt",
    "is_urgent_package",
    "build_coalesced_notification",
    "NotificationBurstCoalescer",
    "FeedbackContextStore",
    "extract_feedback_event",
    "build_feedback_correction_card",
    "resolve_feedback_action_command",
]

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants & Validation Patterns
# ---------------------------------------------------------------------------

URGENT_EVENT_NAMES = frozenset(
    {
        "Test",
        "PreToolUse",
        "PreToolApproval",
        "WeComAsk",
        "WaitingForUser",
        "WaitingReminder",
    }
)
_URGENT_EVENT_NAMES_LOWER = frozenset(name.lower() for name in URGENT_EVENT_NAMES)
URGENT_STATUS_KEYWORDS = ("出错", "失败", "异常", "等待确认", "等待输入", "拦截")

INACCURATE_REASON_LABELS: dict[int, str] = {
    1: "与问题无关",
    2: "内容不完整",
    3: "内容有错误",
    4: "数据分析错误",
}

EXEC_DELIVERY_STATES: dict[str, str] = {
    "accepted": "⏳ 执行中",
    "running": "⏳ 执行中",
    "sending": "⏳ 执行中",
    "waiting": "⏸️ 等待确认",
    "confirmed": "✅ 已送达",
    "unconfirmed": "⚠️ 已发出（回执未确认）",
    "partial": "🟠 部分送达（剩余可补发）",
    "unsent": "❌ 未送达",
    "failed": "❌ 未送达",
}

_DELIVERY_STATE_ALIASES: dict[str, str] = {
    "accepted": "running",
    "running": "running",
    "sending": "running",
    "执行中": "running",
    "已受理": "running",
    "发送中": "running",
    "waiting": "waiting",
    "waiting_for_user": "waiting",
    "run_state_waiting_for_user": "waiting",
    "等待确认": "waiting",
    "等待输入": "waiting",
    "confirmed": "confirmed",
    "ok": "confirmed",
    "success": "confirmed",
    "成功": "confirmed",
    "已送达": "confirmed",
    "已确认": "confirmed",
    "unconfirmed": "unconfirmed",
    "uncertain": "unconfirmed",
    "未确认": "unconfirmed",
    "已发出待核对": "unconfirmed",
    "partial": "partial",
    "部分成功": "partial",
    "部分送达": "partial",
    "unsent": "unsent",
    "failed": "failed",
    "error": "failed",
    "rejected": "failed",
    "失败": "failed",
    "未送达": "unsent",
    "未发送": "unsent",
}


def normalize_delivery_state(state: str) -> str:
    """Normalize an execution/delivery state key or Chinese status into a canonical state."""
    raw = str(state or "").strip().lower()
    if not raw:
        return ""
    return _DELIVERY_STATE_ALIASES.get(raw, raw)


def format_delivery_state_label(state: str, *, default: str = "") -> str:
    """Format an execution/delivery state into its unified UX 6 user-facing badge label."""
    raw = str(state or "").strip()
    if not raw:
        return default
    low = raw.lower()
    if low in EXEC_DELIVERY_STATES:
        return EXEC_DELIVERY_STATES[low]
    canon = normalize_delivery_state(low)
    if canon in EXEC_DELIVERY_STATES:
        return EXEC_DELIVERY_STATES[canon]
    return default if default else raw


ACTION_RECEIPT_STATES: dict[str, str] = {
    "received": "📥 已收到",
    "submitted": "📤 已提交到电脑",
    "running": "⏳ 执行中",
    "completed": "✅ 已完成",
    "unconfirmed": "⚠️ 发送未确认",
    "failed": "❌ 执行失败",
}

_ACTION_RECEIPT_STATE_ALIASES: dict[str, str] = {
    "received": "received",
    "accepted": "received",
    "queued": "received",
    "ack": "received",
    "acknowledged": "received",
    "pending": "received",
    "已收到": "received",
    "已接收": "received",
    "已受理": "received",
    "已入队": "received",
    "排队中": "received",
    "📥 已收到": "received",
    "submitted": "submitted",
    "dispatched": "submitted",
    "sent": "submitted",
    "forwarded": "submitted",
    "delivered_to_pc": "submitted",
    "已提交": "submitted",
    "已提交到电脑": "submitted",
    "已转发": "submitted",
    "已投递": "submitted",
    "📤 已提交到电脑": "submitted",
    "running": "running",
    "in_progress": "running",
    "in-progress": "running",
    "executing": "running",
    "working": "running",
    "sending": "running",
    "processing": "running",
    "执行中": "running",
    "运行中": "running",
    "处理中": "running",
    "发送中": "running",
    "⏳ 执行中": "running",
    "completed": "completed",
    "complete": "completed",
    "done": "completed",
    "confirmed": "completed",
    "success": "completed",
    "succeeded": "completed",
    "ok": "completed",
    "finished": "completed",
    "delivered": "completed",
    "已完成": "completed",
    "完成": "completed",
    "已确认": "completed",
    "已送达": "completed",
    "成功": "completed",
    "✅ 已完成": "completed",
    "unconfirmed": "unconfirmed",
    "pending_verify": "unconfirmed",
    "pending-verify": "unconfirmed",
    "uncertain": "unconfirmed",
    "timeout": "unconfirmed",
    "timed_out": "unconfirmed",
    "unknown": "unconfirmed",
    "ambiguous": "unconfirmed",
    "unverified": "unconfirmed",
    "未确认": "unconfirmed",
    "发送未确认": "unconfirmed",
    "待核对": "unconfirmed",
    "待确认": "unconfirmed",
    "超时": "unconfirmed",
    "⚠️ 发送未确认": "unconfirmed",
    "failed": "failed",
    "fail": "failed",
    "error": "failed",
    "err": "failed",
    "rejected": "failed",
    "denied": "failed",
    "canceled": "failed",
    "cancelled": "failed",
    "aborted": "failed",
    "unsent": "failed",
    "失败": "failed",
    "执行失败": "failed",
    "错误": "failed",
    "已拒绝": "failed",
    "未送达": "failed",
    "❌ 执行失败": "failed",
}


def normalize_action_receipt_state(raw: Any) -> str:
    """Normalize an action/delivery receipt state to canonical 5-state (+ failed); fail-closed to 'unconfirmed'."""
    if raw is None or isinstance(raw, bool):
        return "unconfirmed"
    key = str(raw).strip().lower()
    if not key:
        return "unconfirmed"
    return _ACTION_RECEIPT_STATE_ALIASES.get(key, "unconfirmed")


def format_action_receipt_label(
    state: str,
    *,
    detail: str = "",
    max_chars: int = 18,
) -> str:
    """Format a canonical action receipt state into a concise badge clamped to max_chars (default 18)."""
    canon = normalize_action_receipt_state(state)
    base = ACTION_RECEIPT_STATES[canon]
    if isinstance(max_chars, bool):
        limit = 18
    else:
        try:
            limit = int(max_chars)
        except (TypeError, ValueError):
            limit = 18
    if limit <= 0:
        return ""
    clean_detail = clamp_text(detail, limit) if detail else ""
    if not clean_detail:
        return clamp_text(base, limit)
    sep = "："
    if limit <= len(base) + len(sep) + 1:
        return clamp_text(base, limit)
    return clamp_text(f"{base}{sep}{clean_detail}", limit)


def build_receipt_line(state: str, detail: str = "") -> str:
    """Build a full Markdown receipt line for a canonical action receipt state."""
    canon = normalize_action_receipt_state(state)
    base = ACTION_RECEIPT_STATES[canon]
    clean_detail = re.sub(r"\s+", " ", str(detail or "")).strip()
    if clean_detail:
        return f"{base}：{clean_detail}"
    if canon == "unconfirmed":
        return f"{base}（发送结果待核对）"
    return base


def is_confirmed_terminal_receipt(state: str) -> bool:
    """Return True ONLY when state normalizes to confirmed terminal 'completed'."""
    return normalize_action_receipt_state(state) == "completed"

MAX_COALESCED_BULLETS = 8
MAX_COALESCED_CONV_BUTTONS = 4
MAX_COALESCED_WS_CHARS = 32
MAX_COALESCED_MARKDOWN_BYTES = 3600
MAX_SNIPPET_CHARS = 80
MAX_PROMPT_PREVIEW_CHARS = 120
MAX_MODEL_CHARS = 80
MAX_REASON_CHARS = 300
MAX_WINDOW_SEC = 300.0

FEEDBACK_ID_RE = re.compile(r"^fb_[0-9a-f]{8,24}$")
FULL_CONV_ID_RE = re.compile(r"^[0-9a-fA-F-]{6,64}$")
SHORT_CONV_ID_RE = re.compile(r"^[0-9a-f]{6,16}$")

_RATING_UP = frozenset({"1", "accurate", "like", "up", "positive", "thumbs_up"})
_RATING_DOWN = frozenset({"2", "inaccurate", "dislike", "down", "negative", "thumbs_down"})
_RATING_CANCEL = frozenset({"3", "cancel"})

_SAFE_SID_CHAR_RE = re.compile(r"[^A-Za-z0-9_-]+")


# ---------------------------------------------------------------------------
# Part A: Burst Notification Coalescer (短窗防轰炸聚合)
# ---------------------------------------------------------------------------


def _sanitize_window_sec(raw: Any, default: float = 0.0) -> float:
    if isinstance(raw, bool):
        return default
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(val):
        return default
    if val <= 0.0:
        return 0.0
    return min(val, MAX_WINDOW_SEC)


def is_urgent_package(pkg: dict[str, Any]) -> bool:
    """Return True if a notification package must bypass coalescing and deliver immediately."""
    if not isinstance(pkg, dict):
        return False

    if bool(pkg.get("force_send")):
        return True
    if bool(str(pkg.get("undelivered_id") or "").strip()):
        return True
    resend_raw = pkg.get("resend_id")
    if bool(resend_raw) and bool(str(resend_raw).strip()):
        return True

    event = pkg.get("event") if isinstance(pkg.get("event"), dict) else {}

    event_name = str(event.get("event_name") or pkg.get("event_name") or "").strip()
    if event_name.lower() in _URGENT_EVENT_NAMES_LOWER:
        return True

    if str(event.get("error") or "").strip():
        return True

    if str(event.get("run_state") or "").strip().upper() == "RUN_STATE_WAITING_FOR_USER":
        return True

    status_label = str(event.get("status_label") or pkg.get("status_label") or "").strip()
    if status_label and any(kw in status_label for kw in URGENT_STATUS_KEYWORDS):
        return True

    return False


def _extract_pkg_event(pkg: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(pkg, dict):
        return {}
    ev = pkg.get("event")
    return ev if isinstance(ev, dict) else {}


def _is_item_private(pkg: dict[str, Any], event: dict[str, Any], global_priv: bool) -> bool:
    return (
        global_priv
        or bool(pkg.get("enqueued_privacy_mode"))
        or bool(event.get("enqueued_privacy_mode"))
        or bool(pkg.get("privacy_mode"))
        or bool(event.get("privacy_mode"))
    )


def _safe_short_conv_id(conv_id: str) -> str:
    cleaned = _SAFE_SID_CHAR_RE.sub("", str(conv_id or "").strip())
    return cleaned[:8].lower()


def _enforce_markdown_byte_ceiling(
    header: str,
    bullet_blocks: list[tuple[str, str]],
    overflow_line: str,
    max_bytes: int = MAX_COALESCED_MARKDOWN_BYTES,
) -> str:
    """Assemble markdown and enforce a strict UTF-8 byte ceiling (<= max_bytes)."""
    full_lines: list[str] = [header]
    for bullet, snippet in bullet_blocks:
        full_lines.append(bullet)
        if snippet:
            full_lines.append(snippet)
    if overflow_line:
        full_lines.append(overflow_line)
    text = "\n".join(full_lines).strip()
    if len(text.encode("utf-8")) <= max_bytes:
        return text

    # Step 1: Drop optional reply snippets first to keep all bullets intact.
    compact_lines: list[str] = [header]
    for bullet, _snippet in bullet_blocks:
        compact_lines.append(bullet)
    if overflow_line:
        compact_lines.append(overflow_line)
    compact_text = "\n".join(compact_lines).strip()
    if len(compact_text.encode("utf-8")) <= max_bytes:
        return compact_text

    # Step 2: Hard UTF-8 byte boundary truncation with clean ellipsis.
    return truncate_utf8_bytes(compact_text, max_bytes, suffix="…")


def build_coalesced_notification(
    items: list[dict[str, Any]],
    *,
    cfg: dict[str, Any],
) -> tuple[str, dict[str, Any] | None, dict[str, Any]]:
    """Build a coalesced markdown digest and optional companion action card for a burst batch.

    Deduplicates items by case-folded `conversation_id` while preserving first-seen
    order (keeping the latest event and noting `(×N)`). Strictly enforces per-item and
    global `privacy_mode`, clamps workspace names, and caps markdown UTF-8 length to
    `<= 3600` bytes (safely under WeCom's 4096-byte markdown limit).
    """
    safe_cfg = cfg if isinstance(cfg, dict) else {}
    global_priv = bool(safe_cfg.get("privacy_mode", False))
    include_reply = bool(safe_cfg.get("include_latest_reply", True))
    interactive_cards = bool(safe_cfg.get("wecom_bot_interactive_cards", True))

    valid_items = [it for it in (items or []) if isinstance(it, dict)]
    if not valid_items:
        return (
            "",
            None,
            {
                "count": 0,
                "unique_count": 0,
                "conv_ids": [],
                "any_privacy": global_priv,
                "workspaces": [],
            },
        )

    # Deduplicate using tagged, case-folded keys so case-variants merge with sticky
    # privacy and literal "__anon_*" IDs can never collide with anonymous entries.
    dedup_map: OrderedDict[tuple[str, Any], dict[str, Any]] = OrderedDict()
    for idx, pkg in enumerate(valid_items):
        event = _extract_pkg_event(pkg)
        conv_id = str(event.get("conversation_id") or pkg.get("conversation_id") or "").strip()
        item_priv = _is_item_private(pkg, event, global_priv)
        key: tuple[str, Any] = ("id", conv_id.lower()) if conv_id else ("anon", idx)
        existing = dedup_map.get(key)
        if existing is None:
            dedup_map[key] = {
                "pkg": pkg,
                "event": event,
                "conv_id": conv_id,
                "sid": _safe_short_conv_id(conv_id),
                "count": 1,
                "privacy": item_priv,
                "last_idx": idx,
            }
        else:
            existing["pkg"] = pkg
            existing["event"] = event
            existing["conv_id"] = conv_id
            existing["sid"] = _safe_short_conv_id(conv_id)
            existing["count"] += 1
            existing["privacy"] = existing["privacy"] or item_priv
            existing["last_idx"] = idx

    deduped = list(dedup_map.values())
    total_count = len(valid_items)
    any_privacy = global_priv or any(entry["privacy"] for entry in deduped)

    priv_cfg = dict(safe_cfg)
    priv_cfg["privacy_mode"] = True
    pub_cfg = dict(safe_cfg)
    pub_cfg["privacy_mode"] = False

    header = f"**📦 聚合通知（{total_count} 项任务完成）**"
    bullet_blocks: list[tuple[str, str]] = []
    conv_ids: list[str] = []
    workspaces: list[str] = []
    seen_ws: set[str] = set()

    for idx, entry in enumerate(deduped):
        conv_id = entry["conv_id"]
        if conv_id:
            conv_ids.append(conv_id)

        event = entry["event"]
        sid = entry["sid"]
        item_priv = entry["privacy"]
        dup_count = entry["count"]
        dup_tag = f" (×{dup_count})" if dup_count > 1 else ""

        eff_cfg = priv_cfg if item_priv else pub_cfg
        vis = resolve_visible_event_fields(event, eff_cfg)
        status_label = clamp_text(vis["status_label"], 30) or "任务更新"
        ws_name = "" if item_priv else clamp_text(vis["workspace_name"], MAX_COALESCED_WS_CHARS)

        if ws_name and ws_name not in seen_ws:
            seen_ws.add(ws_name)
            workspaces.append(ws_name)

        if idx >= MAX_COALESCED_BULLETS:
            continue

        if item_priv:
            if sid:
                bullet_blocks.append((f"• 🔒 {status_label} (#{sid}){dup_tag}", ""))
            else:
                bullet_blocks.append((f"• 🔒 {status_label}{dup_tag}", ""))
            continue

        event_name = str(event.get("event_name") or entry["pkg"].get("event_name") or "").strip()
        icon = get_status_icon(status_label, event_name)
        raw_slot = event.get("conv_slot")
        slot_num = 0
        if not isinstance(raw_slot, bool) and raw_slot is not None:
            try:
                slot_num = int(raw_slot)
            except (TypeError, ValueError):
                slot_num = 0
        slot_tag = f"[{slot_num}] " if slot_num > 0 else ""

        raw_title = vis["conversation_title"] or vis["summary"] or "当前对话"
        title = clamp_text(raw_title, 52) or "当前对话"
        sid_part = f" (`#{sid}`)" if sid else ""

        if ws_name:
            bullet_line = f"• {icon} {slot_tag}**{ws_name}** · {title}{sid_part}{dup_tag}"
        else:
            bullet_line = f"• {icon} {slot_tag}**{title}**{sid_part}{dup_tag}"

        snippet_line = ""
        if include_reply:
            raw_reply = str(event.get("latest_reply") or "").strip()
            if raw_reply:
                digest_text, _was_condensed, _orig_len = build_reply_digest(
                    raw_reply,
                    max_chars=MAX_SNIPPET_CHARS,
                    mode="brief",
                )
                snippet = clamp_text(digest_text, MAX_SNIPPET_CHARS)
                if snippet:
                    snippet_line = f"  > {snippet}"

        bullet_blocks.append((bullet_line, snippet_line))

    overflow = len(deduped) - MAX_COALESCED_BULLETS
    overflow_line = f"… 另有 {overflow} 项" if overflow > 0 else ""
    markdown_text = _enforce_markdown_byte_ceiling(
        header, bullet_blocks, overflow_line, max_bytes=MAX_COALESCED_MARKDOWN_BYTES
    )

    card: dict[str, Any] | None = None
    conv_entries = [e for e in deduped if e["sid"]]
    if interactive_cards and conv_entries:
        recent_sids: list[str] = []
        seen_sids: set[str] = set()
        for entry in conv_entries:
            sid = entry["sid"]
            if sid in seen_sids:
                continue
            seen_sids.add(sid)
            recent_sids.append(sid)
            if len(recent_sids) >= MAX_COALESCED_CONV_BUTTONS:
                break

        buttons: list[dict[str, Any]] = []
        if any_privacy:
            for b_idx, sid in enumerate(recent_sids):
                # "查看 #" (4 chars) + sid[:6] (6 chars) == 10 chars (fits WeCom limit cleanly)
                buttons.append(
                    {
                        "text": clamp_button_text(f"查看 #{sid[:6]}"),
                        "style": 1 if b_idx == 0 else 2,
                        "key": encode_card_action("conv_detail", sid),
                    }
                )
            card = _build_button_card(
                title="聚合快捷操作",
                desc=f"共 {total_count} 项任务完成",
                buttons=buttons[:MAX_BUTTONS],
                task_prefix="coalesce",
            )
        else:
            for b_idx, sid in enumerate(recent_sids):
                # "看 #" (3 chars) + sid[:6] (6 chars) == 9 chars (fits WeCom limit cleanly)
                buttons.append(
                    {
                        "text": clamp_button_text(f"看 #{sid[:6]}"),
                        "style": 1 if b_idx == 0 else 2,
                        "key": encode_card_action("conv_detail", sid),
                    }
                )
            buttons.append(
                {
                    "text": "活跃看板",
                    "style": 2,
                    "key": encode_card_action("cmd", "dashboard"),
                }
            )
            buttons.append(
                {
                    "text": "最近对话",
                    "style": 2,
                    "key": encode_card_action("cmd", "list"),
                }
            )
            if workspaces:
                card_desc = clamp_text(" / ".join(workspaces[:3]), MAX_DESC_CHARS)
            else:
                card_desc = f"共 {len(deduped)} 个会话更新"
            card = _build_button_card(
                title=f"聚合快捷操作 ({total_count}项)",
                desc=card_desc,
                buttons=buttons[:MAX_BUTTONS],
                task_prefix="coalesce",
            )

    summary_meta: dict[str, Any] = {
        "count": total_count,
        "unique_count": len(deduped),
        "conv_ids": conv_ids,
        "any_privacy": any_privacy,
        "workspaces": workspaces,
    }
    return markdown_text, card, summary_meta


class NotificationBurstCoalescer:
    """Thread-safe per-(bot_id, target_chatid) short-window notification aggregator.

    Concurrency guarantees:
    - Never holds `self._lock` while invoking `flush_batch_cb` or acquiring a bucket lock.
    - Serializes flushes per bucket via ref-counted `threading.RLock` so an in-flight
      timer flush completes before an urgent bypass or shutdown drain returns.
    - Isolates callback exceptions per bucket via `_safe_invoke_flush`.
    - `close()` acts as a shutdown barrier preventing zombie timers after teardown.
    """

    def __init__(
        self,
        *,
        flush_batch_cb: Callable[[list[dict[str, Any]]], None],
        window_sec: float = 6.0,
        max_batch_size: int = 8,
        on_flush_error: Callable[[list[dict[str, Any]], Exception], None] | None = None,
    ) -> None:
        self._flush_batch_cb = flush_batch_cb
        self._on_flush_error = on_flush_error
        self._window_sec = _sanitize_window_sec(window_sec, default=0.0)
        self._max_batch_size = max(1, int(max_batch_size))
        self._lock = threading.Lock()
        self._closed = False
        self._buckets: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._timers: dict[tuple[str, str], threading.Timer] = {}
        self._timer_tokens: dict[tuple[str, str], int] = {}
        self._bucket_locks: dict[tuple[str, str], threading.RLock] = {}
        self._bucket_lock_refs: dict[tuple[str, str], int] = {}
        self._token_seq = 0

    @staticmethod
    def _normalize_key(bucket_key: tuple[str, str]) -> tuple[str, str]:
        return (str(bucket_key[0] or ""), str(bucket_key[1] or ""))

    def _checkout_bucket_lock_locked(self, key: tuple[str, str]) -> threading.RLock:
        blk = self._bucket_locks.get(key)
        if blk is None:
            blk = threading.RLock()
            self._bucket_locks[key] = blk
        self._bucket_lock_refs[key] = self._bucket_lock_refs.get(key, 0) + 1
        return blk

    def _release_bucket_lock_ref(self, key: tuple[str, str], blk: threading.RLock) -> None:
        with self._lock:
            refs = self._bucket_lock_refs.get(key, 0) - 1
            if refs <= 0:
                self._bucket_lock_refs.pop(key, None)
                if self._bucket_locks.get(key) is blk:
                    self._bucket_locks.pop(key, None)
            else:
                self._bucket_lock_refs[key] = refs

    @contextlib.contextmanager
    def _bucket_guard(self, key: tuple[str, str]) -> Iterator[None]:
        with self._lock:
            blk = self._checkout_bucket_lock_locked(key)
        blk.acquire()
        try:
            yield
        finally:
            blk.release()
            self._release_bucket_lock_ref(key, blk)

    def _safe_invoke_flush(self, batch: list[dict[str, Any]], key: tuple[str, str]) -> bool:
        if not batch:
            return True
        batch_snapshot = list(batch)
        try:
            self._flush_batch_cb(batch)
            return True
        except Exception as exc:
            logger.exception(
                "NotificationBurstCoalescer flush callback failed for bucket %s (count=%d)",
                key,
                len(batch_snapshot),
            )
            if callable(self._on_flush_error):
                try:
                    self._on_flush_error(list(batch_snapshot), exc)
                except Exception:
                    logger.exception(
                        "NotificationBurstCoalescer on_flush_error hook failed for bucket %s (count=%d)",
                        key,
                        len(batch_snapshot),
                    )
            return False

    def submit(
        self,
        pkg: dict[str, Any],
        *,
        bucket_key: tuple[str, str],
        window_sec: float | None = None,
    ) -> str:
        """Submit a package into a bucket.

        Returns:
        - `"immediate"`: coalescer is closed, urgent package, or window <= 0 (flushes
          and drains any prior pending items for the same bucket first; caller sends `pkg`).
        - `"flushed_full"`: bucket reached `max_batch_size` (or timer failed to start)
          and was flushed immediately.
        - `"buffered"`: appended to bucket with a single daemon timer armed.
        """
        key = self._normalize_key(bucket_key)
        eff_window = (
            self._window_sec
            if window_sec is None
            else _sanitize_window_sec(window_sec, default=0.0)
        )

        if is_urgent_package(pkg) or eff_window <= 0.0:
            with self._lock:
                if self._closed:
                    return "immediate"
            self.flush_bucket(key)
            return "immediate"

        should_flush = False
        timer_to_cancel: threading.Timer | None = None

        with self._lock:
            if self._closed:
                return "immediate"
            bucket = self._buckets.setdefault(key, [])
            bucket.append(pkg)
            if len(bucket) >= self._max_batch_size:
                timer_to_cancel = self._timers.pop(key, None)
                self._timer_tokens.pop(key, None)
                should_flush = True
            elif key not in self._timers:
                self._token_seq += 1
                token = self._token_seq
                timer = threading.Timer(eff_window, self._on_timer, args=(key, token))
                timer.daemon = True
                self._timers[key] = timer
                self._timer_tokens[key] = token
                try:
                    timer.start()
                except Exception:
                    logger.exception(
                        "NotificationBurstCoalescer timer.start() failed for bucket %s",
                        key,
                    )
                    self._timers.pop(key, None)
                    self._timer_tokens.pop(key, None)
                    should_flush = True

        if timer_to_cancel is not None:
            timer_to_cancel.cancel()
        if should_flush:
            self.flush_bucket(key)
            return "flushed_full"
        return "buffered"

    def _on_timer(self, key: tuple[str, str], token: int) -> None:
        with self._bucket_guard(key):
            with self._lock:
                if self._closed or self._timer_tokens.get(key) != token:
                    return
                self._timer_tokens.pop(key, None)
                self._timers.pop(key, None)
                batch = self._buckets.pop(key, [])
            if batch:
                self._safe_invoke_flush(batch, key)

    def flush_bucket(self, bucket_key: tuple[str, str]) -> int:
        """Immediately flush and drain one bucket outside `self._lock`; returns flushed count."""
        key = self._normalize_key(bucket_key)
        with self._bucket_guard(key):
            with self._lock:
                if self._closed:
                    return 0
                batch = self._buckets.pop(key, [])
                timer = self._timers.pop(key, None)
                self._timer_tokens.pop(key, None)
            if timer is not None:
                timer.cancel()
            if batch:
                self._safe_invoke_flush(batch, key)
            return len(batch)

    def _drain_all(self, *, mark_closed: bool, flush: bool) -> int:
        with self._lock:
            if mark_closed:
                self._closed = True
            timers = list(self._timers.values())
            self._timers.clear()
            self._timer_tokens.clear()
            pending_map = {k: b for k, b in self._buckets.items() if b}
            self._buckets.clear()
            inflight_keys = set(self._bucket_locks.keys())

        for timer in timers:
            timer.cancel()

        all_keys = sorted(inflight_keys | set(pending_map.keys()))
        total = 0
        for key in all_keys:
            batch = pending_map.get(key)
            with self._bucket_guard(key):
                if flush and batch:
                    total += len(batch)
                    self._safe_invoke_flush(batch, key)
        return total

    def flush_all(self) -> int:
        """Cancel all active timers, flush all pending buckets, and drain in-flight flushes."""
        return self._drain_all(mark_closed=False, flush=True)

    def close(self, *, flush: bool = True) -> int:
        """Shutdown barrier: reject future buffering, cancel timers, and optionally flush all."""
        return self._drain_all(mark_closed=True, flush=flush)

    def close_and_drain(self, *, wait_timeout_sec: float = 0.5) -> list[dict[str, Any]]:
        """Shutdown barrier without invoking `flush_batch_cb`: reject future buffering,
        cancel all timers, pop buffered batches in insertion order, and wait briefly for
        any active in-flight per-bucket flush locks to complete.
        """
        with self._lock:
            self._closed = True
            timers = list(self._timers.values())
            self._timers.clear()
            self._timer_tokens.clear()
            drained: list[dict[str, Any]] = []
            for batch in self._buckets.values():
                if batch:
                    drained.extend(batch)
            self._buckets.clear()
            inflight_entries: list[tuple[tuple[str, str], threading.RLock]] = []
            for key in list(self._bucket_locks.keys()):
                blk = self._checkout_bucket_lock_locked(key)
                inflight_entries.append((key, blk))

        for timer in timers:
            timer.cancel()

        deadline = time.monotonic() + max(0.0, float(wait_timeout_sec))
        for key, blk in inflight_entries:
            acquired = False
            try:
                remaining = deadline - time.monotonic()
                if remaining > 0.0:
                    acquired = blk.acquire(blocking=True, timeout=remaining)
                else:
                    acquired = blk.acquire(blocking=False)
            finally:
                if acquired:
                    blk.release()
                self._release_bucket_lock_ref(key, blk)

        return drained

    def pending_count(self) -> int:
        """Return total currently buffered package count across all buckets."""
        with self._lock:
            return sum(len(b) for b in self._buckets.values())


# ---------------------------------------------------------------------------
# Part B: Native WeCom `feedback` (👍/👎) Store & Event Handler
# ---------------------------------------------------------------------------


def _normalize_rating(raw_type: Any) -> str:
    if isinstance(raw_type, bool) or raw_type is None:
        return "unknown"
    if isinstance(raw_type, int):
        if raw_type == 1:
            return "up"
        if raw_type == 2:
            return "down"
        if raw_type == 3:
            return "cancel"
        return "unknown"
    if isinstance(raw_type, (dict, list, tuple, set)):
        return "unknown"
    token = str(raw_type).strip().lower()
    if token in _RATING_UP:
        return "up"
    if token in _RATING_DOWN:
        return "down"
    if token in _RATING_CANCEL:
        return "cancel"
    return "unknown"


class FeedbackContextStore:
    """Thread-safe bounded LRU + TTL store mapping WeCom `feedback_id` to session context.

    Ownership checks are strictly fail-closed: exact `(chatid, bot_id)` equality is
    required by default and empty strings are never treated as wildcards.
    """

    def __init__(
        self,
        *,
        max_entries: int = 200,
        ttl_sec: float = 86400.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._max_entries = max(1, int(max_entries))
        self._ttl_sec = max(0.0, float(ttl_sec))
        self._clock: Callable[[], float] = clock or time.monotonic
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def _is_expired(self, entry: dict[str, Any], now_mono: float) -> bool:
        age = now_mono - float(entry.get("_mono", 0.0))
        if self._ttl_sec <= 0.0:
            return age >= 0.0
        return age > self._ttl_sec

    def _prune_expired_locked(self, now_mono: float) -> None:
        expired_keys = [
            k for k, v in self._entries.items() if self._is_expired(v, now_mono)
        ]
        for k in expired_keys:
            self._entries.pop(k, None)

    @staticmethod
    def _public_copy(entry: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in entry.items() if not k.startswith("_")}

    @staticmethod
    def _check_ownership(
        entry: dict[str, Any],
        *,
        chatid: str,
        bot_id: str,
        require_chat: bool = False,
    ) -> bool:
        """Fail-closed ownership check requiring exact `(chatid, bot_id)` match."""
        stored_chat = str(entry.get("chatid") or "").strip()
        req_chat = str(chatid or "").strip()
        stored_bot = str(entry.get("bot_id") or "").strip()
        req_bot = str(bot_id or "").strip()

        if require_chat and (not stored_chat or not req_chat):
            return False
        return (stored_chat == req_chat) and (stored_bot == req_bot)

    def register(
        self,
        *,
        conv_id: str,
        bot_id: str = "",
        chatid: str = "",
        userid: str = "",
        workspace_name: str = "",
        prompt_preview: str = "",
        model: str = "",
        privacy_mode: bool = False,
        feedback_id: str = "",
    ) -> str:
        """Register a new feedback context and return its `fb_<hex>` identifier."""
        raw_fid = feedback_id.strip() if isinstance(feedback_id, str) else ""
        if raw_fid and FEEDBACK_ID_RE.fullmatch(raw_fid):
            fid = raw_fid
        else:
            fid = f"fb_{uuid.uuid4().hex[:12]}"
        is_priv = bool(privacy_mode)
        now_mono = self._clock()
        entry: dict[str, Any] = {
            "feedback_id": fid,
            "conv_id": str(conv_id or "").strip(),
            "bot_id": str(bot_id or "").strip(),
            "chatid": str(chatid or "").strip(),
            "userid": str(userid or "").strip(),
            "workspace_name": "" if is_priv else clamp_text(str(workspace_name or ""), 80),
            "prompt_preview": ""
            if is_priv
            else clamp_text(str(prompt_preview or ""), MAX_PROMPT_PREVIEW_CHARS),
            "model": "" if is_priv else clamp_text(str(model or ""), MAX_MODEL_CHARS),
            "privacy_mode": is_priv,
            "created_at": time.time(),
            "rated": "",
            "reason": "",
            "rated_at": 0.0,
            "_mono": now_mono,
        }

        with self._lock:
            self._prune_expired_locked(now_mono)
            self._entries[fid] = entry
            self._entries.move_to_end(fid)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

        return fid

    def get(
        self,
        feedback_id: str,
        *,
        chatid: str = "",
        bot_id: str = "",
        verify_owner: bool = True,
        require_chat: bool = False,
    ) -> dict[str, Any] | None:
        """Look up a non-expired feedback context with fail-closed ownership verification."""
        fid = str(feedback_id or "").strip()
        if not fid or not FEEDBACK_ID_RE.fullmatch(fid):
            return None

        now_mono = self._clock()
        with self._lock:
            self._prune_expired_locked(now_mono)
            entry = self._entries.get(fid)
            if entry is None:
                return None
            if verify_owner and not self._check_ownership(
                entry, chatid=chatid, bot_id=bot_id, require_chat=require_chat
            ):
                return None
            self._entries.move_to_end(fid)
            return self._public_copy(entry)

    def record_rating(
        self,
        feedback_id: str,
        rating: str,
        *,
        reason: str = "",
        chatid: str = "",
        bot_id: str = "",
        require_chat: bool = False,
    ) -> dict[str, Any] | None:
        """Record user rating (`up`/`down`/`cancel`) and optional reason for an owned entry."""
        fid = str(feedback_id or "").strip()
        if not fid or not FEEDBACK_ID_RE.fullmatch(fid):
            return None

        norm_rating = _normalize_rating(rating)
        if norm_rating == "unknown":
            return None

        now_mono = self._clock()
        with self._lock:
            self._prune_expired_locked(now_mono)
            entry = self._entries.get(fid)
            if entry is None:
                return None
            if not self._check_ownership(
                entry, chatid=chatid, bot_id=bot_id, require_chat=require_chat
            ):
                return None
            entry["rated"] = norm_rating
            entry["reason"] = clamp_text(str(reason or ""), MAX_REASON_CHARS)
            entry["rated_at"] = time.time()
            self._entries.move_to_end(fid)
            return self._public_copy(entry)

    def __len__(self) -> int:
        now_mono = self._clock()
        with self._lock:
            self._prune_expired_locked(now_mono)
            return len(self._entries)


def _is_scalar_text_value(val: Any) -> bool:
    return val is not None and not isinstance(val, (dict, list, tuple, set, bool))


def _normalize_inaccurate_reasons(raw_reasons: Any) -> list[str]:
    if not isinstance(raw_reasons, list):
        return []
    reasons: list[str] = []
    for item in raw_reasons:
        if isinstance(item, bool) or item is None:
            continue
        if isinstance(item, int):
            reasons.append(INACCURATE_REASON_LABELS.get(item, str(item)))
            continue
        if isinstance(item, str):
            text = item.strip()
            if not text:
                continue
            if text.isdigit():
                code = int(text)
                reasons.append(INACCURATE_REASON_LABELS.get(code, text))
            else:
                reasons.append(text)
            continue
        if isinstance(item, dict):
            picked = ""
            for field in ("reason", "text", "desc"):
                cand = item.get(field)
                if _is_scalar_text_value(cand) and str(cand).strip():
                    picked = str(cand).strip()
                    break
            if not picked:
                for code_field in ("code", "id"):
                    cand_code = item.get(code_field)
                    if isinstance(cand_code, int) and not isinstance(cand_code, bool):
                        picked = INACCURATE_REASON_LABELS.get(cand_code, str(cand_code))
                        break
                    if isinstance(cand_code, str) and cand_code.strip().isdigit():
                        c_int = int(cand_code.strip())
                        picked = INACCURATE_REASON_LABELS.get(c_int, cand_code.strip())
                        break
            if picked:
                reasons.append(picked)
    return reasons


def extract_feedback_event(body: dict[str, Any]) -> dict[str, Any] | None:
    """Parse WeCom `aibot_event_callback` payload for `eventtype == "feedback_event"`.

    Supports nested `body["event"]["feedback_event"]`, `body["event"]`, and flat `body`.
    Rejects non-scalar string fields, restricts generic `"id"` lookup to `feedback_event` /
    `event` containers (never top-level `body`), and maps official WeCom numeric
    `inaccurate_reason_list` codes to Chinese labels.
    """
    if not isinstance(body, dict):
        return None

    event_obj = body.get("event") if isinstance(body.get("event"), dict) else {}

    def _pick_scalar_from(sources: list[dict[str, Any]], *names: str) -> str:
        for src in sources:
            for name in names:
                val = src.get(name)
                if _is_scalar_text_value(val):
                    text = str(val).strip()
                    if text:
                        return text
        return ""

    raw_event_type_present = False
    event_type = ""
    for src in (event_obj, body):
        if not isinstance(src, dict):
            continue
        for key_name in ("eventtype", "event_type", "EventType"):
            if key_name in src and src[key_name] is not None:
                raw_event_type_present = True
                val = src[key_name]
                if not _is_scalar_text_value(val):
                    return None
                text = str(val).strip().lower()
                if text:
                    event_type = text
                    break
        if event_type:
            break

    if raw_event_type_present:
        if event_type != "feedback_event":
            return None
    else:
        has_feedback_marker = (
            isinstance(event_obj.get("feedback_event"), dict)
            or isinstance(body.get("feedback_event"), dict)
            or "feedback_id" in event_obj
            or "FeedbackId" in event_obj
            or "feedback_id" in body
            or "FeedbackId" in body
        )
        if not has_feedback_marker:
            return None

    inner_sources: list[dict[str, Any]] = []
    for candidate in (
        event_obj.get("feedback_event"),
        body.get("feedback_event"),
        event_obj,
    ):
        if isinstance(candidate, dict) and candidate:
            inner_sources.append(candidate)

    all_sources: list[dict[str, Any]] = list(inner_sources)
    if body:
        all_sources.append(body)

    # Generic "id" is ONLY searched inside `feedback_event` / `event` dicts, never outer `body`.
    feedback_id = _pick_scalar_from(inner_sources, "id", "feedback_id", "FeedbackId")
    if not feedback_id:
        feedback_id = _pick_scalar_from([body], "feedback_id", "FeedbackId")
    if not feedback_id:
        return None

    raw_type: Any = None
    for src in all_sources:
        for name in ("type", "feedback_type", "FeedbackType"):
            if name in src:
                val = src[name]
                if val is not None and not isinstance(val, (dict, list, tuple, set)):
                    if isinstance(val, bool) or str(val).strip() != "":
                        raw_type = val
                        break
        if raw_type is not None:
            break

    rating = _normalize_rating(raw_type)
    content = _pick_scalar_from(all_sources, "content", "feedback_content", "FeedbackContent")

    raw_reasons: Any = None
    for src in all_sources:
        for name in ("inaccurate_reason_list", "InaccurateReasonList"):
            if name in src and src[name] is not None:
                raw_reasons = src[name]
                break
        if raw_reasons is not None:
            break
    reasons = _normalize_inaccurate_reasons(raw_reasons)

    return {
        "feedback_id": feedback_id,
        "raw_type": raw_type,
        "rating": rating,
        "content": content,
        "reasons": reasons,
    }


def build_feedback_correction_card(
    feedback_id: str,
    ctx: dict[str, Any],
    *,
    privacy_mode: bool = False,
) -> dict[str, Any]:
    """Build a WeCom `button_interaction` correction card when user clicks 👎."""
    fid = str(feedback_id or "").strip()
    safe_ctx = ctx if isinstance(ctx, dict) else {}
    raw_conv_id = str(safe_ctx.get("conv_id") or safe_ctx.get("conversation_id") or "").strip()
    sid = raw_conv_id[:8].lower() if FULL_CONV_ID_RE.fullmatch(raw_conv_id) else ""
    if sid and not SHORT_CONV_ID_RE.fullmatch(sid):
        sid = ""

    valid_fb_target = bool(
        FEEDBACK_ID_RE.fullmatch(fid) and SHORT_CONV_ID_RE.fullmatch(sid)
    )
    eff_priv = (
        bool(privacy_mode)
        or bool(safe_ctx.get("privacy_mode"))
        or bool(safe_ctx.get("enqueued_privacy_mode"))
    )

    fallback_buttons = [
        {
            "text": "切换模型",
            "style": 1,
            "key": encode_card_action("cfg", "view:model"),
        },
        {
            "text": "设置中心",
            "style": 2,
            "key": encode_card_action("cmd", "settings"),
        },
    ]

    if eff_priv:
        desc = f"会话 #{sid}" if sid else "快捷处理"
        if valid_fb_target:
            buttons = [
                {
                    "text": "更强模型重做",
                    "style": 1,
                    "key": encode_card_action("fb_act", f"retry_strong:{fid}"),
                },
                {
                    "text": "补充要求重改",
                    "style": 2,
                    "key": encode_card_action("fb_act", f"refine:{fid}"),
                },
                {
                    "text": "查看详情",
                    "style": 2,
                    "key": encode_card_action("conv_detail", sid),
                },
            ]
        else:
            buttons = fallback_buttons
        return _build_button_card(
            title="收到反馈 · 快捷纠偏",
            desc=desc,
            buttons=buttons,
            task_prefix="fb",
        )

    ws_name = str(safe_ctx.get("workspace_name") or "").strip()
    prompt_preview = str(safe_ctx.get("prompt_preview") or "").strip()
    model = str(safe_ctx.get("model") or "").strip()

    if ws_name and sid:
        suffix = f" · #{sid}"
        ws_budget = max(4, MAX_DESC_CHARS - len(suffix))
        desc = f"{clamp_text(ws_name, ws_budget)}{suffix}"
    elif ws_name:
        desc = clamp_text(ws_name, MAX_DESC_CHARS)
    elif sid:
        desc = f"会话 #{sid}"
    else:
        desc = "请选择纠偏方式"

    if prompt_preview:
        sub_title = clamp_text(f"原任务：{prompt_preview}", MAX_SUB_TITLE_CHARS)
    elif model:
        sub_title = clamp_text(
            f"当前模型：{model} · 可换更强模型重做或补充要求继续改",
            MAX_SUB_TITLE_CHARS,
        )
    else:
        sub_title = "可一键换更强模型重做，或切回原对话补充要求继续修改"

    if valid_fb_target:
        buttons = [
            {
                "text": "更强模型重做",
                "style": 1,
                "key": encode_card_action("fb_act", f"retry_strong:{fid}"),
            },
            {
                "text": "补充要求继续改",
                "style": 2,
                "key": encode_card_action("fb_act", f"refine:{fid}"),
            },
            {
                "text": "查看完整上下文",
                "style": 2,
                "key": encode_card_action("conv_detail", sid),
            },
            {
                "text": "展开全文",
                "style": 2,
                "key": encode_card_action("conv_full", sid),
            },
        ]
    else:
        buttons = fallback_buttons

    return _build_button_card(
        title="👎 收到反馈 · 一键纠偏",
        desc=desc,
        sub_title=sub_title,
        buttons=buttons,
        task_prefix="fb",
    )


def resolve_feedback_action_command(
    arg: str,
    store: FeedbackContextStore,
    *,
    chatid: str = "",
    bot_id: str = "",
) -> tuple[str, str]:
    """Resolve `fb_act` card callback argument `{verb}:{fid}` into `(internal_cmd, toast)`."""
    if not isinstance(arg, str) or ":" not in arg:
        return ("", "无效的反馈操作参数")

    verb_raw, _sep, fid_raw = arg.strip().partition(":")
    verb = verb_raw.strip().lower()
    fid = fid_raw.strip()

    if verb not in ("retry_strong", "refine"):
        return ("", "不支持的反馈操作")

    if not FEEDBACK_ID_RE.fullmatch(fid):
        return ("", "该反馈记录已过期或无权操作")

    if store is None or not str(chatid or "").strip():
        return ("", "该反馈记录已过期或无权操作")

    ctx = store.get(
        fid,
        chatid=chatid,
        bot_id=bot_id,
        verify_owner=True,
        require_chat=True,
    )
    if ctx is None:
        return ("", "该反馈记录已过期或无权操作")

    raw_conv_id = str(ctx.get("conv_id") or "").strip()
    if not FULL_CONV_ID_RE.fullmatch(raw_conv_id):
        return ("", "该反馈关联的会话标识无效")

    sid = raw_conv_id[:8].lower()
    if not SHORT_CONV_ID_RE.fullmatch(sid):
        return ("", "该反馈关联的会话标识无效")

    if verb == "retry_strong":
        raw_reason = str(ctx.get("reason") or "").strip()
        if raw_reason:
            clean_reason = redact_secrets(raw_reason)
            clean_reason = re.sub(r"[\x00-\x1f\x7f\r\n]+", " ", clean_reason)
            clean_reason = re.sub(r"\s+", " ", clean_reason).strip()
            clean_reason = clamp_text(clean_reason, MAX_REASON_CHARS)
            if clean_reason:
                return (f"/fb_retry_strong {sid} {clean_reason}", "已触发：更强模型重做")
        return (f"/fb_retry_strong {sid}", "已触发：更强模型重做")

    return (f"/use {sid}", "已切回原对话，请直接回复补充要求")
