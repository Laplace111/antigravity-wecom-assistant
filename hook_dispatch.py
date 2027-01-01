"""Fast Antigravity lifecycle hook entrypoint (Stop, SessionStart, and PreToolUse approval)."""
from __future__ import annotations

import http.client
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

# Ensure local modules resolve regardless of CWD (hooks run from ~/.gemini/config)
APP_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
if not getattr(sys, "frozen", False) and str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from bridge_client import MAX_BRIDGE_RESPONSE_BYTES, post_json_loopback  # noqa: E402
from config_store import (  # noqa: E402
    append_log,
    get_or_create_bridge_token,
    load_config,
    sanitize_utf8_text,
    save_ls_session,
)
from interactive_gate import classify_tool_risk  # noqa: E402
from net_utils import urlopen_loopback  # noqa: E402
from transcript_parser import (  # noqa: E402
    build_event_from_hook,
    format_notification_text,
    is_ask_question_tool_name,
    is_intermediate_stop_payload,
    is_subagent_hook_payload,
    parse_ask_question_tool_args,
)


_VALID_PRETOOL_DECISIONS = frozenset({"allow", "deny", "ask", "force_ask"})
ASK_QUESTION_SYNC_MAX_REASON_CHARS = 2000


def format_ask_question_sync_reason(
    answers_summary: list[dict[str, Any]],
    *,
    max_chars: int = ASK_QUESTION_SYNC_MAX_REASON_CHARS,
) -> tuple[bool, str]:
    """Format multi-question answers without ever truncating any answer; return (False, '') on overflow."""
    if not isinstance(answers_summary, list) or not answers_summary:
        return False, ""
    cap = max(1, int(max_chars))
    items: list[tuple[int, str, str, str]] = []
    for qi, raw_item in enumerate(answers_summary, 1):
        entry = raw_item if isinstance(raw_item, dict) else {}
        q_raw = sanitize_utf8_text(str(entry.get("question") or "")).strip()
        q_one = " ".join(q_raw.split())
        ans = sanitize_utf8_text(str(entry.get("answer") or "")).strip()
        is_custom = bool(entry.get("is_custom", False)) or (
            str(entry.get("reply_mode") or "").strip().lower() in ("text", "voice")
        )
        custom_tag = " (自定义回复)" if is_custom else ""
        items.append((qi, q_one, ans, custom_tag))

    passes: list[str] = [
        # Pass 1: full header + 140-char question stems
        "用户已通过企业微信回复了以下问题，请直接采纳用户选择继续执行，不要再重复弹窗提问：\n"
        + "\n".join(f"Q{qi}: {q[:140]}\nA{qi}{ctag}: {ans}" for qi, q, ans, ctag in items),
        # Pass 2: short header + 60-char question stems
        "企业微信用户回复（请直接采纳，勿重复提问）：\n"
        + "\n".join(f"Q{qi}: {q[:60]}\nA{qi}{ctag}: {ans}" for qi, q, ans, ctag in items),
        # Pass 3: short header + 24-char question stems
        "企业微信用户回复（请直接采纳，勿重复提问）：\n"
        + "\n".join(f"Q{qi}: {q[:24]}\nA{qi}{ctag}: {ans}" for qi, q, ans, ctag in items),
        # Pass 4: compact header, no question stems, full answers
        "企微回复：\n" + "\n".join(f"Q{qi} A{qi}{ctag}: {ans}" for qi, _q, ans, ctag in items),
        # Pass 5: minimal A{qi}: {ans} only
        "\n".join(f"A{qi}: {ans}" for qi, _q, ans, _ctag in items),
    ]
    for cand in passes:
        clean = sanitize_utf8_text(cand)
        if len(clean) <= cap:
            return True, clean
    return False, ""


def _has_detailed_push_mode(cfg: dict[str, Any], event_or_payload: dict[str, Any]) -> bool:
    """Return True when push_modes indicates a detailed push mode may apply to this event."""
    try:
        from push_modes import has_detailed_push_mode_for_event
    except Exception:
        return False
    try:
        return bool(has_detailed_push_mode_for_event(cfg, event_or_payload))
    except Exception:
        return False


def _try_post_to_running_app(event_pkg: dict[str, Any], port: int) -> bool:
    ok, code, parsed, err = post_json_loopback(port, "/notify", event_pkg, timeout=1.2)
    if ok:
        return True
    if code >= 400:
        detail = str(parsed.get("error") or err or f"HTTP {code}")
        append_log(f"Hook 转发被本地服务拒绝 (HTTP {code}): {detail}")
    return False


def _post_pretool_to_running_app(
    req_pkg: dict[str, Any],
    port: int,
    timeout_sec: float,
) -> tuple[str, dict[str, Any]]:
    """Send a blocking PreToolUse approval request to the local HTTP bridge (proxy-bypassed).

    Returns `(status, body)` where `status` is:
    - `"ok"`: bridge returned valid JSON object response.
    - `"unreachable"`: assistant is offline / port not listening (`ConnectionRefusedError`,
      `FileNotFoundError`, or legacy HTTP 404). Callers intentionally fail open (`{}`) so
      closing the push assistant never bricks Antigravity's built-in tool confirmation flow.
    - `"timeout"`: request exceeded `timeout_sec`; caller enforces `pretool_timeout_action`.
    - `"error"`: mid-flight connection reset / broken pipe / aborted socket, HTTP 4xx/5xx,
      or malformed/empty response; caller enforces `pretool_timeout_action` instead of failing open.
    """
    url = f"http://127.0.0.1:{port}/pretool"
    data = sanitize_utf8_text(json.dumps(req_pkg, ensure_ascii=False)).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "X-Bridge-Token": get_or_create_bridge_token(),
        },
    )
    try:
        with urlopen_loopback(req, timeout=max(5.0, float(timeout_sec))) as resp:
            raw = resp.read(MAX_BRIDGE_RESPONSE_BYTES).decode("utf-8", errors="replace")
            if not raw.strip():
                return "error", {"error": "empty_response"}
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError as exc:
                return "error", {"error": f"invalid_json: {exc}"}
            if not isinstance(obj, dict):
                return "error", {"error": "non_object_response"}
            return "ok", obj
    except urllib.error.HTTPError as exc:
        try:
            exc.read(65536)
        except Exception:
            pass
        finally:
            try:
                exc.close()
            except Exception:
                pass
        if exc.code == 404:
            return "unreachable", {"error": "old_bridge_no_pretool"}
        return "error", {"error": f"HTTP {exc.code}", "http_status": exc.code}
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", None)
        if isinstance(reason, TimeoutError):
            return "timeout", {"error": "timeout"}
        # Mid-flight socket drop/reset after connect (e.g. bridge crash/restart while awaiting approval):
        # treat as "error" so pretool_timeout_action (deny/ask) is enforced instead of silently failing open.
        if isinstance(
            reason,
            (ConnectionResetError, BrokenPipeError, ConnectionAbortedError, http.client.HTTPException),
        ):
            return "error", {"error": f"connection_interrupted: {reason}"}
        winerr = getattr(reason, "winerror", None)
        errno_val = getattr(reason, "errno", None)
        if winerr in (10053, 10054) or errno_val in (32, 104):
            return "error", {"error": f"connection_interrupted: {reason}"}
        # Port refused / endpoint absent -> assistant is offline; intentionally fail open ("unreachable").
        if isinstance(reason, (ConnectionRefusedError, FileNotFoundError)):
            return "unreachable", {"error": str(reason)}
        return "unreachable", {"error": str(reason)}
    except TimeoutError:
        return "timeout", {"error": "timeout"}
    except Exception as exc:
        return "error", {"error": str(exc)}


def _sanitize_pretool_output(resp: dict[str, Any], *, max_reason_chars: int = 500) -> dict[str, Any]:
    """Build a strict protojson PreToolUse stdout payload containing ONLY valid schema keys."""
    if not isinstance(resp, dict):
        return {}
    decision = str(resp.get("decision") or "").strip().lower()
    if decision not in _VALID_PRETOOL_DECISIONS:
        return {}
    out: dict[str, Any] = {"decision": decision}
    reason = str(resp.get("reason") or "").strip()
    if reason:
        cap = max(200, int(max_reason_chars))
        out["reason"] = sanitize_utf8_text(reason)[:cap]
    return out


def _handle_pretool_ask_question(
    payload: dict[str, Any],
    cfg: dict[str, Any],
    tool_call: dict[str, Any],
    tool_name: str,
    tool_args: dict[str, Any],
) -> dict[str, Any]:
    """Intercept `ask_question` / `AskUserQuestion` and route to WeCom; strictly fail-open to desktop."""
    if not cfg.get("ask_question_sync_enabled", False):
        return {}

    questions = parse_ask_question_tool_args(tool_args)
    if not questions:
        return {}

    cwd = str(payload.get("cwd") or "").strip()
    ws_paths = payload.get("workspacePaths") if isinstance(payload.get("workspacePaths"), list) else []
    artifact_dir = str(payload.get("artifactDirectoryPath") or "").strip()
    timeout_sec = max(15, min(1800, int(cfg.get("ask_question_sync_timeout_sec", 300))))

    req_pkg = {
        "kind": "ask_question",
        "conversation_id": str(payload.get("conversationId") or "").strip(),
        "workspace_paths": [str(p) for p in ws_paths if str(p or "").strip()],
        "cwd": cwd,
        "artifact_dir": artifact_dir,
        "last_user_input": str(payload.get("lastUserInput") or "")[:300],
        "step_idx": payload.get("stepIdx"),
        "tool_call": {
            "id": str(tool_call.get("id") or ""),
            "name": tool_name,
            "args": tool_args,
        },
        "questions": questions,
        "timeout_sec": timeout_sec,
    }
    port = int(cfg.get("server_port", 18765))
    status, body = _post_pretool_to_running_app(req_pkg, port, timeout_sec=timeout_sec + 25)
    if status == "ok":
        if body.get("skipped") is True and not str(body.get("decision") or "").strip():
            return {}
        decision_str = str(body.get("decision") or "").strip().lower()
        if body.get("handoff_desktop") is True or decision_str == "allow":
            return {"decision": "allow"}
        if decision_str == "deny":
            raw_reason = sanitize_utf8_text(str(body.get("reason") or "")).strip()
            if len(raw_reason) > ASK_QUESTION_SYNC_MAX_REASON_CHARS:
                answers_list = body.get("answers")
                if isinstance(answers_list, list) and answers_list:
                    ok_fmt, fitted = format_ask_question_sync_reason(
                        answers_list,
                        max_chars=ASK_QUESTION_SYNC_MAX_REASON_CHARS,
                    )
                    if ok_fmt and fitted:
                        body = dict(body)
                        body["reason"] = fitted
                    else:
                        append_log(
                            f"Hook(PreToolUse:ask_question) 回复内容超过 {ASK_QUESTION_SYNC_MAX_REASON_CHARS} 字符上限"
                            "且压缩题干后仍无法完整保留全部答案，已交回桌面端选择以避免静默截断"
                        )
                        return {"decision": "allow"}
                else:
                    append_log(
                        f"Hook(PreToolUse:ask_question) reason 长度（{len(raw_reason)}）超过 "
                        f"{ASK_QUESTION_SYNC_MAX_REASON_CHARS} 字符上限且缺少结构化 answers，已交回桌面端选择以避免静默截断"
                    )
                    return {"decision": "allow"}
        sanitized = _sanitize_pretool_output(body, max_reason_chars=ASK_QUESTION_SYNC_MAX_REASON_CHARS)
        if sanitized:
            return sanitized
        append_log("Hook(PreToolUse:ask_question) 服务响应缺少有效 decision，已交回桌面端选择")
        return {"decision": "allow"}
    if status == "timeout":
        append_log(f"Hook(PreToolUse:ask_question) 等待企业微信选择超时（{timeout_sec}秒），已交回桌面端选择")
        return {"decision": "allow"}
    if status == "error":
        err_info = str(body.get("error") or "service_error").strip()
        append_log(f"Hook(PreToolUse:ask_question) 服务返回异常 ({err_info})，已交回桌面端选择")
        return {"decision": "allow"}
    append_log(f"Hook(PreToolUse:ask_question) 推送助手未运行或不可达，已交回桌面端选择 ({body.get('error', '')})")
    return {}


def _pretool_fallback_decision(
    timeout_action: str,
    *,
    ask_reason: str,
    deny_reason: str,
) -> dict[str, Any]:
    if timeout_action == "ask":
        return {"decision": "ask", "reason": ask_reason}
    return {"decision": "deny", "reason": deny_reason}


def _handle_pretool_use(payload: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    tool_call = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    tool_name = str(tool_call.get("name") or "").strip()
    tool_args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}

    if is_ask_question_tool_name(tool_name):
        return _handle_pretool_ask_question(payload, cfg, tool_call, tool_name, tool_args)

    if not cfg.get("pretool_approval_enabled", False):
        return {}

    cwd = str(payload.get("cwd") or "").strip()
    ws_paths = payload.get("workspacePaths") if isinstance(payload.get("workspacePaths"), list) else []
    artifact_dir = str(payload.get("artifactDirectoryPath") or "").strip()

    # Fast local classification first so safe commands/edits have <1ms overhead and zero network calls
    risk = classify_tool_risk(
        tool_name,
        tool_args,
        cwd=cwd,
        workspace_paths=[str(p) for p in ws_paths if str(p or "").strip()],
        artifact_dir=artifact_dir,
        custom_rules=str(cfg.get("pretool_custom_rules") or ""),
    )
    if not risk.get("is_risky"):
        return {}

    timeout_sec = max(15, min(600, int(cfg.get("pretool_timeout_sec", 120))))
    timeout_action = str(cfg.get("pretool_timeout_action") or "deny").strip().lower()
    if timeout_action not in ("deny", "ask"):
        timeout_action = "deny"

    req_pkg = {
        "conversation_id": str(payload.get("conversationId") or "").strip(),
        "workspace_paths": [str(p) for p in ws_paths if str(p or "").strip()],
        "cwd": cwd,
        "artifact_dir": artifact_dir,
        "last_user_input": str(payload.get("lastUserInput") or "")[:300],
        "step_idx": payload.get("stepIdx"),
        "tool_call": {
            "id": str(tool_call.get("id") or ""),
            "name": tool_name,
            "args": tool_args,
        },
        "risk": risk,
        "timeout_sec": timeout_sec,
    }
    port = int(cfg.get("server_port", 18765))
    status, body = _post_pretool_to_running_app(req_pkg, port, timeout_sec=timeout_sec + 20)
    if status == "ok":
        if body.get("skipped") is True and not str(body.get("decision") or "").strip():
            # Bridge explicitly deferred to Antigravity's built-in host confirmation policy
            return {}
        sanitized = _sanitize_pretool_output(body)
        if sanitized:
            return sanitized
        append_log(f"Hook(PreToolUse) 审批服务响应缺少有效 decision，执行策略={timeout_action}: {risk.get('summary', '')}")
        return _pretool_fallback_decision(
            timeout_action,
            ask_reason="企微远程审批响应无效（缺少明确决定），请改在电脑端确认",
            deny_reason="企微远程审批响应无效（缺少明确决定），已按安全策略自动拦截高危操作",
        )
    if status == "timeout":
        append_log(f"Hook(PreToolUse) 等待远程审批超时，执行策略={timeout_action}: {risk.get('summary', '')}")
        return _pretool_fallback_decision(
            timeout_action,
            ask_reason="企微远程审批超时，请改在电脑端确认",
            deny_reason=f"企微远程审批超时（{timeout_sec}秒未确认），已自动拦截高危操作",
        )
    if status == "error":
        err_info = str(body.get("error") or "service_error").strip()
        append_log(f"Hook(PreToolUse) 审批服务返回异常 ({err_info})，执行策略={timeout_action}: {risk.get('summary', '')}")
        return _pretool_fallback_decision(
            timeout_action,
            ask_reason=f"企微远程审批服务异常（{err_info}），请改在电脑端确认",
            deny_reason=f"企微远程审批服务异常（{err_info}），已按安全策略自动拦截高危操作",
        )
    # Offline fail-open policy: when the local push assistant is closed/unreachable
    # (ConnectionRefusedError / FileNotFoundError / legacy 404), return {} so Antigravity
    # falls back to its own built-in host confirmation policy instead of bricking tool calls.
    # Mid-flight connection resets/broken pipes and HTTP/JSON errors are classified as "error" above.
    append_log(f"Hook(PreToolUse) 推送助手未运行或不可达，已安全放行 ({body.get('error', '')})")
    return {}


def _handle_hook() -> dict[str, Any]:
    # Persist live Antigravity Desktop Language Server address/CSRF for remote lookup,
    # but NEVER overwrite ls_session.json from ephemeral CLI agy.exe turns (AGY_IM_SILENT_HOOK=1).
    if os.environ.get("AGY_IM_SILENT_HOOK") != "1":
        save_ls_session(
            os.environ.get("ANTIGRAVITY_LS_ADDRESS", ""),
            os.environ.get("ANTIGRAVITY_CSRF_TOKEN", ""),
        )

    try:
        raw_bytes = sys.stdin.buffer.read()
        raw = raw_bytes.decode("utf-8", errors="replace")
    except Exception:
        try:
            raw = sys.stdin.read()
        except Exception:
            raw = ""

    if not raw.strip():
        return {}

    # Strip any stray UTF-16 surrogates so downstream JSON/UTF-8 encoding never fails
    raw = sanitize_utf8_text(raw)

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        append_log(f"Hook stdin JSON 解析失败: {exc}")
        return {}

    if not isinstance(payload, dict):
        return {}

    cfg = load_config()
    event_name = str(payload.get("hookEventName") or "Stop")
    # PreToolUse approval must NEVER be silently bypassed just because normal push ("enabled") is paused!
    if event_name == "PreToolUse":
        return _handle_pretool_use(payload, cfg)

    if not cfg.get("enabled", True):
        return {}

    # Skip Stop/SessionStart hook notifications for turns triggered directly by our own CLI controller
    if os.environ.get("AGY_IM_SILENT_HOOK") == "1":
        return {}

    if event_name not in ("Stop", "SessionStart"):
        return {}
    if event_name == "SessionStart" and not cfg.get("notify_on_session_start", False):
        return {}
    if event_name == "Stop" and not cfg.get("notify_on_stop", True):
        return {}
    if (
        event_name == "Stop"
        and cfg.get("skip_user_canceled", False)
        and str(payload.get("terminationReason") or "") == "USER_CANCELED"
    ):
        return {}

    # Fast-path subagent skip using payload rootConversationId / parentConversationId before heavy I/O
    if cfg.get("skip_subagent_hooks", True) and is_subagent_hook_payload(payload):
        return {}

    # Fast-path skip intermediate Stop hooks when Antigravity explicitly marks fullyIdle=false
    # (turn paused while waiting for background commands, timers, workflows, or child subagents).
    # Allow through when any scoped/global detailed push mode may apply so app.py can decide.
    allow_detailed_intermediate: bool | None = None
    raw_reason = str(payload.get("terminationReason") or "").strip().upper()
    if (
        event_name == "Stop"
        and cfg.get("skip_non_idle_stop", True)
        and raw_reason == "NO_TOOL_CALL"
        and is_intermediate_stop_payload(payload)
    ):
        allow_detailed_intermediate = _has_detailed_push_mode(cfg, payload)
        if not allow_detailed_intermediate:
            cid_short = str(payload.get("conversationId") or "").strip()[:8]
            append_log(f"Hook(Stop) 跳过中间等待步骤 (cid={cid_short or '-'}, fullyIdle=False)")
            return {}

    # Build in read-only mode so hook_dispatch never races cross-process on conv_slots / conv_registry;
    # app.py assigns slots & records conversation metadata when processing /notify.
    event = build_event_from_hook(payload, readonly=True)
    if cfg.get("skip_subagent_hooks", True) and event.get("is_subagent"):
        return {}
    if (
        event_name == "Stop"
        and cfg.get("skip_non_idle_stop", True)
        and event.get("is_intermediate_stop")
    ):
        if allow_detailed_intermediate is None:
            allow_detailed_intermediate = (
                _has_detailed_push_mode(cfg, payload) or _has_detailed_push_mode(cfg, event)
            )
        if not allow_detailed_intermediate:
            cid_short = str(event.get("short_conv_id") or "").strip()
            reason_tag = "fullyIdle=False" if event.get("fully_idle") is False else "子代理仍在运行"
            append_log(f"Hook(Stop) 跳过中间等待步骤 (cid={cid_short or '-'}, {reason_tag})")
            return {}

    if not int(event.get("conv_slot") or 0):
        event["_needs_slot_reformat"] = True

    priv_on = bool(cfg.get("privacy_mode", False))
    event["enqueued_privacy_mode"] = priv_on
    message = format_notification_text(event, cfg, readonly=True)
    prefix = str(cfg.get("title_prefix") or "").strip()
    ws_part = (
        str(event.get("workspace_name") or "").strip()
        if ((not priv_on) and cfg.get("include_workspace", True))
        else ""
    )
    st_part = str(event.get("status_label") or "任务更新").strip()
    title_parts = [p for p in (prefix, ws_part, st_part) if p]
    title = " · ".join(title_parts) if title_parts else st_part
    event_pkg = {
        "title": title,
        "message": message,
        "event": event,
        "enqueued_privacy_mode": priv_on,
    }

    port = int(cfg.get("server_port", 18765))
    if _try_post_to_running_app(event_pkg, port):
        cid_short = str(event.get("short_conv_id") or "").strip()
        fi_val = event.get("fully_idle")
        fi_tag = f", fullyIdle={fi_val}" if fi_val is not None else ""
        append_log(f"Hook({event_name}) 已转发至运行中的推送助手 (cid={cid_short or '-'}{fi_tag})")
        return {}

    # Assistant is not open: skip silently so offline turns never pile up and replay later.
    return {}


def _write_stdout_json(result: dict[str, Any]) -> None:
    """Write valid UTF-8 JSON to stdout regardless of Windows GBK console/pipe encoding."""
    payload_text = sanitize_utf8_text(json.dumps(result, ensure_ascii=False)) + "\n"
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        try:
            sys.stdout.flush()
        except Exception:
            pass
        buf.write(payload_text.encode("utf-8"))
        buf.flush()
        return
    # Pure ASCII fallback for text-only streams without a binary buffer
    sys.stdout.write(json.dumps(result, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def main() -> None:
    result: dict[str, Any] = {}
    try:
        out = _handle_hook()
        if isinstance(out, dict):
            result = out
    except Exception as exc:
        append_log(f"Hook 处理异常(已安全放行): {exc}")
        result = {}
    # Always return valid UTF-8 protojson to stdout so Antigravity never blocks or fails
    _write_stdout_json(result)


if __name__ == "__main__":
    main()
