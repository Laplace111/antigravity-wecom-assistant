"""Remote PreToolUse approval gate, active /ask user channel, and waiting-for-user watcher.

Standard-library only module coordinating:
1. High-risk tool call classification for Antigravity `PreToolUse` hooks.
2. Thread-safe blocking request/response registry for both:
   - `POST /pretool` remote approval cards + text/voice fallback + per-session exemptions
   - `POST /ask` active Agent-to-user WeCom questions (cards + text/voice answers)
3. Lightweight `RUN_STATE_WAITING_FOR_USER` watcher with boot anti-spam and away-policy awareness.
"""
from __future__ import annotations

import inspect
import json
import os
import re
import tempfile
import threading
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from config_store import (
    GEMINI_CONFIG_DIR,
    assign_conv_slot,
    get_conversation_meta,
    get_conversation_route,
    get_global_hook_status,
    load_antigravity_projects,
    load_config,
    record_conversation_meta,
)
from system_presence import evaluate_away_push_policy, get_presence_snapshot
from transcript_parser import (
    UNASSIGNED_PROJECT_NAME,
    extract_pending_waiting_choice,
    is_sensitive_file,
    list_live_conversations,
    list_live_conversations_checked,
)

# ---------------------------------------------------------------------------
# High-risk tool classification
# ---------------------------------------------------------------------------

_SHELL_TOOL_NAMES = frozenset({
    "run_command",
    "send_command_input",
    "bash",
    "shell",
    "execute_command",
    "run_shell_command",
    "terminal",
    "powershell",
    "cmd",
    "mcp_agy-fast_fast_run_checks",
    "fast_run_checks",
    "run_checks",
})

_FILE_WRITE_TOOL_NAMES = frozenset({
    "write_file",
    "edit_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
    "delete_file",
    "remove_file",
    "mcp_agy-fast_fast_apply_edits",
    "fast_apply_edits",
    "apply_edits",
})

_GIT_GLOBAL_OPTS = r"(?:\s+(?:-[Cc]\s+\S+|--git-dir(?:=|\s+)\S+|--work-tree(?:=|\s+)\S+|--no-pager|-p|--paginate))*"

_SHELL_RISK_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "rm_rf",
        "破坏性删除",
        re.compile(
            r"(?i)(?:\brm\s+(?:[^\n;&|]*\s)?(?:-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|--recursive\b[^\n;&|]*--force\b|--force\b[^\n;&|]*--recursive\b)"
            r"|\brm\s+(?:[^\n;&|]*\s)?-[a-z]*r[a-z]*(?:\s|$)"
            r"|\brm\s+(?:[^\n;&|]*\s)?--recursive\b)"
        ),
    ),
    (
        "ps_remove_recurse",
        "破坏性删除",
        re.compile(
            r"(?i)\b(?:remove-item|rm|ri|del|erase|rd|rmdir)\b[^\n;&|]*(?:\s-r(?:ec(?:u(?:r(?:s(?:e)?)?)?)?)?(?:\s|$))"
        ),
    ),
    (
        "win_rmdir_del",
        "破坏性删除",
        re.compile(
            r"(?i)(?:\b(?:rmdir|rd)\b[^\n;&|]*\s/[a-z]*s\b"
            r"|\b(?:del|erase)\b[^\n;&|]*\s/[a-z]*[fs][a-z]*\b)"
        ),
    ),
    (
        "disk_wipe",
        "磁盘/分区破坏",
        re.compile(
            r"(?i)\b(?:format\s+[a-z]:|diskpart|shred|wipefs|mkfs(?:\.[a-z0-9]+)?)\b"
        ),
    ),
    (
        "git_force_push",
        "Git 强推",
        re.compile(
            r"(?i)\bgit" + _GIT_GLOBAL_OPTS + r"\s+push\b[^\n;&|]*(?:\s-f\b|--force\b|--force-with-lease\b|\s\+\S+|\s:\S+)"
        ),
    ),
    (
        "git_destructive",
        "Git 不可逆重置",
        re.compile(
            r"(?i)\bgit" + _GIT_GLOBAL_OPTS + r"\s+(?:reset\s+--hard\b|clean\s+[^\n;&|]*-[a-z]*f|checkout\s+--\s+\.|branch\s+-D\b|stash\s+(?:drop|clear)\b|filter-branch\b)"
        ),
    ),
    (
        "pipe_exec",
        "远程脚本执行",
        re.compile(
            r"(?i)(?:\b(?:curl|wget)\b[^\n;&|]*\|\s*(?:sudo\s+)?(?:[A-Za-z0-9_./\\-]*[/\\])?(?:sh|bash|zsh|pwsh|powershell|python\d?)\b"
            r"|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n;&|]*(?:\|\s*(?:iex|invoke-expression)\b)"
            r"|\b(?:iex|invoke-expression)\b[^\n;&|]*(?:\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|http://|https://)\b)"
            r"|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n;&|]*\s-e(?:nc(?:odedcommand)?)?\s+\S+"
            r"|\b(?:curl|wget)\b[^\n]*\s-[oO]\s+(\S+)[^\n]*(?:&&|;)\s*(?:sudo\s+)?(?:[A-Za-z0-9_./\\-]*[/\\])?(?:sh|bash|zsh|pwsh|powershell|python\d?)\b[^\n]*\1)"
        ),
    ),
    (
        "sys_power_reg",
        "系统/权限变更",
        re.compile(
            r"(?i)(?:\b(?:shutdown|reboot|restart-computer|stop-computer)\b"
            r"|\breg\s+(?:delete|add)\b"
            r"|\b(?:icacls|takeown|sc\s+delete|net\s+user|net\s+localgroup)\b"
            r"|\bchmod\s+(?:-R\s+)?777\b"
            r"|\bchown\s+-R\b"
            r"|\btaskkill\b[^\n;&|]*\s/f\b"
            r"|\bstop-process\b[^\n;&|]*\s-f(?:orce)?\b)"
        ),
    ),
    (
        "db_cloud_destroy",
        "数据库/云资源破坏",
        re.compile(
            r"(?i)(?:\bdrop\s+(?:table|database|schema)\b"
            r"|\btruncate\s+table\b"
            r"|\bkubectl\s+delete\b"
            r"|\bterraform\s+destroy\b"
            r"|\bdocker\s+(?:system|volume)\s+prune\b"
            r"|\bdocker\s+rm\b[^\n;&|]*(?:\s-f\b|--force\b))"
        ),
    ),
    (
        "pkg_publish",
        "对外发布",
        re.compile(
            r"(?i)\b(?:npm\s+publish|yarn\s+publish|pnpm\s+publish|twine\s+upload|cargo\s+publish|gh\s+release\s+(?:create|delete))\b"
        ),
    ),
    (
        "sensitive_path_cmd",
        "敏感路径/凭证",
        re.compile(
            r"(?i)(?:\.gemini[/\\]config[/\\]hooks\.json"
            r"|\.ssh[/\\]"
            r"|\.aws[/\\]"
            r"|\.gnupg[/\\]"
            r"|\bid_rsa\b"
            r"|\bid_ed25519\b"
            r"|\bbridge_token\b"
            r"|\b(?:data[/\\])?config\.json\b"
            r"|\bls_session\.json\b"
            r"|\bmcp_config\.json\b"
            r"|\b(?:credentials|secrets?|oauth_creds)\.json\b"
            r"|(?:^|[\s\"'/\\])\.env(?:\.(?!example\b|sample\b|template\b)[a-z0-9._-]+)?(?:$|[\s\"'&;|])"
            r"|\.[a-z0-9_-]*\.(?:pem|key|p12|pfx|kdbx)\b"
            r"|(?:^|[\s\"'/\\])[^\s\"'/\\]+\.(?:pem|key|p12|pfx|kdbx)(?:$|[\s\"'&;|])"
            r"|windows[/\\]system32"
            r"|/etc/(?:passwd|shadow|sudoers))"
        ),
    ),
)


def _norm_ws_preview(text: str, max_len: int = 160) -> str:
    clean = re.sub(r"\s+", " ", str(text or "")).strip()
    if len(clean) <= max_len:
        return clean
    return clean[: max_len - 1].rstrip() + "…"


from path_security import has_unsafe_windows_path_syntax, is_within_root, safe_resolve_path


def _is_path_under(path: Path, root: Path) -> bool:
    return is_within_root(path, root)


def _normalize_shell_cmd(cmd: str) -> str:
    """Join PowerShell/Unix/cmd line continuations so multi-line obfuscated flags still match."""
    s = str(cmd or "").replace("\r\n", "\n").replace("\r", "\n")
    s = re.sub(r"[`\\^]\s*\n\s*", " ", s)
    return s.strip()


def _extract_shell_command(tool_args: dict[str, Any]) -> str:
    if not isinstance(tool_args, dict):
        return ""
    for key in ("CommandLine", "command", "cmd", "Command", "script", "Script", "Input", "input"):
        val = tool_args.get(key)
        if isinstance(val, str) and val.strip():
            return _normalize_shell_cmd(val)
    cmds = tool_args.get("commands")
    if isinstance(cmds, str) and cmds.strip():
        try:
            cmds = json.loads(cmds)
        except Exception:
            return _normalize_shell_cmd(cmds)
    if isinstance(cmds, list):
        parts: list[str] = []
        for item in cmds:
            if isinstance(item, dict):
                c = item.get("command") or item.get("CommandLine") or item.get("cmd")
                if isinstance(c, str) and c.strip():
                    parts.append(_normalize_shell_cmd(c))
            elif isinstance(item, str) and item.strip():
                parts.append(_normalize_shell_cmd(item))
        if parts:
            return "\n".join(parts)
    return ""


def _extract_file_targets(tool_args: dict[str, Any], default_cwd: str = "") -> tuple[list[Path], str]:
    """Return `(targets, parse_error)`. If lazy-JSON `edits` cannot be parsed, return a non-empty `parse_error` (fail-closed)."""
    if not isinstance(tool_args, dict):
        return [], ""
    base_cwd = str(tool_args.get("cwd") or default_cwd or "").strip()
    raw_paths: list[str] = []
    parse_err = ""
    for key in ("Path", "path", "TargetFile", "target_file", "file_path", "FilePath"):
        val = tool_args.get(key)
        if isinstance(val, str) and val.strip():
            raw_paths.append(val.strip())
    edits = tool_args.get("edits")
    if isinstance(edits, str) and edits.strip():
        try:
            parsed_edits = json.loads(edits)
            if isinstance(parsed_edits, list):
                edits = parsed_edits
            else:
                parse_err = "edits JSON 不是数组"
        except Exception as exc:
            parse_err = f"edits JSON 解析失败: {exc}"
    if isinstance(edits, list):
        for item in edits:
            if isinstance(item, dict):
                ep = item.get("path") or item.get("Path")
                if isinstance(ep, str) and ep.strip():
                    raw_paths.append(ep.strip())

    out: list[Path] = []
    seen: set[str] = set()
    for raw in raw_paths:
        if has_unsafe_windows_path_syntax(raw) is not None:
            resolved = Path(raw)
        else:
            try:
                p = Path(raw).expanduser()
                if not p.is_absolute() and base_cwd:
                    p = Path(base_cwd).expanduser() / p
                safe_p = safe_resolve_path(p)
                resolved = safe_p if safe_p is not None else Path(raw)
            except (OSError, RuntimeError, ValueError):
                resolved = Path(raw)
        norm = os.path.normcase(str(resolved))
        if norm not in seen:
            seen.add(norm)
            out.append(resolved)
    return out, parse_err


def _match_custom_rules(haystack: str, custom_rules: str) -> str | None:
    if not haystack or not str(custom_rules or "").strip():
        return None
    for raw_line in re.split(r"[\r\n;]+", str(custom_rules)):
        rule = raw_line.strip()
        if not rule or rule.startswith("#"):
            continue
        try:
            if re.search(rule, haystack, re.IGNORECASE):
                return rule
        except re.error:
            if rule.lower() in haystack.lower():
                return rule
    return None


def classify_tool_risk(
    tool_name: str,
    tool_args: dict[str, Any] | None = None,
    *,
    cwd: str = "",
    workspace_paths: list[str] | None = None,
    artifact_dir: str = "",
    custom_rules: str = "",
) -> dict[str, Any]:
    """Classify a PreToolUse tool invocation as safe or high-risk."""
    tname = str(tool_name or "").strip()
    tlow = tname.lower()
    args = tool_args if isinstance(tool_args, dict) else {}

    base_result: dict[str, Any] = {
        "is_risky": False,
        "risk_level": "safe",
        "category": "",
        "summary": "",
        "detail": "",
        "matched_rule": "",
        "tool_name": tname,
    }

    # 1. Shell command execution tools (including MCP run_checks and send_command_input)
    if tlow in _SHELL_TOOL_NAMES or tlow.endswith("_command") or tlow.endswith("_run_checks"):
        cmd = _extract_shell_command(args)
        if not cmd:
            return base_result
        for rule_id, category, rx in _SHELL_RISK_RULES:
            if rx.search(cmd):
                return {
                    "is_risky": True,
                    "risk_level": "high",
                    "category": category,
                    "summary": _norm_ws_preview(cmd, 140),
                    "detail": cmd[:1200],
                    "matched_rule": rule_id,
                    "tool_name": tname,
                }
        custom_hit = _match_custom_rules(cmd, custom_rules)
        if custom_hit:
            return {
                "is_risky": True,
                "risk_level": "high",
                "category": "自定义规则",
                "summary": _norm_ws_preview(cmd, 140),
                "detail": cmd[:1200],
                "matched_rule": f"custom:{custom_hit[:40]}",
                "tool_name": tname,
            }
        return base_result

    # 2. File write / edit / delete tools
    if tlow in _FILE_WRITE_TOOL_NAMES or any(
        k in tlow for k in ("write_file", "edit_file", "delete_file", "apply_edits")
    ):
        targets, parse_err = _extract_file_targets(args, default_cwd=cwd)
        if parse_err:
            return {
                "is_risky": True,
                "risk_level": "high",
                "category": "可疑路径写入",
                "summary": _norm_ws_preview(f"{tname} ({parse_err})", 140),
                "detail": f"工具：{tname}\n原因：{parse_err}",
                "matched_rule": "unparseable_edit_targets",
                "tool_name": tname,
            }
        if not targets:
            return base_result

        # 2a. Unsafe Windows path syntax (UNC / \\?\ / \\.\ / ADS / reserved device) & sensitive file check (always high risk)
        for p in targets:
            unsafe_reason = has_unsafe_windows_path_syntax(str(p))
            if unsafe_reason:
                return {
                    "is_risky": True,
                    "risk_level": "high",
                    "category": "可疑路径写入",
                    "summary": _norm_ws_preview(f"{tname} -> {p} ({unsafe_reason})", 140),
                    "detail": f"工具：{tname}\n目标路径：{p}\n命中规则：{unsafe_reason}",
                    "matched_rule": "unsafe_windows_path_syntax",
                    "tool_name": tname,
                }
            if safe_resolve_path(p) is None:
                return {
                    "is_risky": True,
                    "risk_level": "high",
                    "category": "可疑路径写入",
                    "summary": _norm_ws_preview(f"{tname} -> {p} (路径无法安全解析)", 140),
                    "detail": f"工具：{tname}\n目标路径：{p}\n命中规则：路径无法安全解析（可能存在符号链接循环或非法路径）",
                    "matched_rule": "unresolvable_path",
                    "tool_name": tname,
                }
            sens_reason = is_sensitive_file(p)
            if sens_reason:
                return {
                    "is_risky": True,
                    "risk_level": "high",
                    "category": "敏感文件写入",
                    "summary": _norm_ws_preview(f"{tname} -> {p.name} ({sens_reason})", 140),
                    "detail": f"工具：{tname}\n目标路径：{p}\n命中规则：{sens_reason}",
                    "matched_rule": f"sensitive_file:{sens_reason}",
                    "tool_name": tname,
                }

        # 2b. Outside workspace / artifact directory check (fail-closed if no safe roots; never blindly trust home/root cwd)
        allowed_roots: list[Path] = []
        ws_clean = [str(r or "").strip() for r in (workspace_paths or []) if str(r or "").strip()]
        raw_root_cands: list[str] = list(ws_clean)
        if str(artifact_dir or "").strip():
            raw_root_cands.append(str(artifact_dir).strip())
        if not ws_clean and str(cwd or "").strip():
            cwd_res = safe_resolve_path(str(cwd).strip())
            home_res = safe_resolve_path(Path.home())
            gem_res = safe_resolve_path(GEMINI_CONFIG_DIR)
            is_too_broad = False
            if cwd_res is None:
                is_too_broad = True
            elif cwd_res == cwd_res.parent:
                is_too_broad = True
            elif home_res is not None and os.path.normcase(str(cwd_res)) == os.path.normcase(str(home_res)):
                is_too_broad = True
            elif gem_res is not None and is_within_root(cwd_res, gem_res):
                is_too_broad = True
            if not is_too_broad:
                raw_root_cands.append(str(cwd).strip())

        for raw_r in raw_root_cands:
            resolved_r = safe_resolve_path(raw_r)
            if resolved_r is not None:
                allowed_roots.append(resolved_r)
        if not allowed_roots:
            return {
                "is_risky": True,
                "risk_level": "high",
                "category": "工作区外修改",
                "summary": _norm_ws_preview(f"{tname} -> {targets[0]} (未识别安全工作区)", 140),
                "detail": f"工具：{tname}\n目标路径（无法确认位于授权工作区内）：{targets[0]}",
                "matched_rule": "outside_workspace",
                "tool_name": tname,
            }
        for p in targets:
            if not any(_is_path_under(p, r) for r in allowed_roots):
                return {
                    "is_risky": True,
                    "risk_level": "high",
                    "category": "工作区外修改",
                    "summary": _norm_ws_preview(f"{tname} -> {p}", 140),
                    "detail": f"工具：{tname}\n目标路径（位于当前工作区外）：{p}",
                    "matched_rule": "outside_workspace",
                    "tool_name": tname,
                }

        # 2c. Custom rules against target paths
        joined_paths = "\n".join(str(p) for p in targets)
        custom_hit = _match_custom_rules(joined_paths, custom_rules)
        if custom_hit:
            return {
                "is_risky": True,
                "risk_level": "high",
                "category": "自定义规则",
                "summary": _norm_ws_preview(f"{tname} -> {targets[0]}", 140),
                "detail": f"工具：{tname}\n目标路径：\n{joined_paths[:1000]}",
                "matched_rule": f"custom:{custom_hit[:40]}",
                "tool_name": tname,
            }
        return base_result

    # 3. Other tools: only trigger if user custom_rules explicitly match
    if str(custom_rules or "").strip():
        probe = f"{tname} {args}"[:1500]
        custom_hit = _match_custom_rules(probe, custom_rules)
        if custom_hit:
            return {
                "is_risky": True,
                "risk_level": "high",
                "category": "自定义规则",
                "summary": _norm_ws_preview(probe, 140),
                "detail": probe[:1200],
                "matched_rule": f"custom:{custom_hit[:40]}",
                "tool_name": tname,
            }

    return base_result


# ---------------------------------------------------------------------------
# Blocking request state machine for /pretool and /ask
# ---------------------------------------------------------------------------

# Explicit high-risk approval commands ONLY (generic words like "ok"/"yes"/"同意" must NEVER approve high-risk ops!)
_APPROVAL_ALLOW_WORDS = frozenset({
    "放行",
    "放行本次",
    "允许本次",
    "允许执行",
    "批准执行",
    "allow",
    "approve",
})

_APPROVAL_AMBIGUOUS_ACK_WORDS = frozenset({
    "ok",
    "okay",
    "y",
    "yes",
    "好的",
    "好",
    "行",
    "可以",
    "同意",
    "通过",
    "允许",
    "批准",
    "收到",
    "没问题",
    "嗯",
})

_APPROVAL_SESSION_WORDS = frozenset({
    "免审",
    "本会话免审",
    "本次会话免审",
    "全部放行",
    "始终允许",
    "allowall",
    "allow_all",
    "allow all",
    "session",
})

_APPROVAL_SESSION_CONFIRM_WORDS = frozenset({
    "确认免审",
    "确认本会话免审",
    "确认开启免审",
    "confirm_session",
    "session_confirm",
})

_APPROVAL_SESSION_CANCEL_WORDS = frozenset({
    "取消免审确认",
    "返回审批",
    "返回原选项",
    "cancel_session",
})

_APPROVAL_DENY_WORDS = frozenset({
    "拒绝",
    "拒绝执行",
    "拦截",
    "禁止",
    "不同意",
    "驳回",
    "deny",
    "reject",
    "block",
})

_ASK_CANCEL_WORDS = frozenset({
    "取消",
    "取消提问",
    "算了",
    "放弃",
    "忽略提问",
    "不回答",
    "cancel",
    "转回电脑端",
    "转回桌面",
    "电脑端选",
    "桌面选",
    "回电脑端",
    "回桌面",
    "转桌面",
    "desktop",
})

_ASK_REVEAL_WORDS = frozenset({
    "查看",
    "查看提问",
    "查看提问内容",
    "查看内容",
    "看提问",
    "查看问题",
    "展开",
    "展开提问",
    "view",
})

# Read-only navigation / control commands that should NOT be swallowed by a pending /ask
_SYSTEM_BYPASS_COMMANDS = frozenset({
    "状态",
    "当前状态",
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
    "项目",
    "项目列表",
    "列表",
    "对话列表",
    "最近对话",
    "帮助",
    "用法",
    "菜单",
    "编号",
    "未读",
    "查看未读",
    "断线暂存",
    "补发",
    "补发全部",
    "全部补发",
    "清空未读",
    "恢复审批",
    "取消免审",
    "免审状态",
    "审批状态",
    "停",
    "停止",
    "stop",
    "别做了",
    "中止",
    "停止任务",
    "取消任务",
    "看板",
    "任务看板",
    "活跃看板",
    "全局看板",
    "实时进度",
    "查进度",
    "任务进度",
    "当前进度",
    "执行进度",
    "进度详情",
    "设置",
    "控制台",
    "远程设置",
    "设置中心",
    "偏好设置",
    "静音",
    "免打扰",
    "临时免打扰",
    "免打扰设置",
    "取消静音",
    "关闭静音",
    "取消免打扰",
    "关闭免打扰",
    "多选文件",
    "批量发文件",
    "批量文件",
    "多选发文件",
    "任务表单",
    "高级提任务",
    "配置任务",
    "看内容",
    "查看内容",
    "对话记录",
    "全文",
    "展开全文",
    "查看全文",
    "文件",
    "查看文件",
    "关联文件",
    "详情",
    "看更早",
    "查看详情",
    "最近文件",
    "历史文件",
    "对话详情",
    "新产物",
    "待我处理",
    "待办",
    "待处理",
    "待办事项",
    "pending",
    "todo",
    "后台任务",
    "查看后台",
    "后台运行",
    "推送模式",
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

_SYSTEM_BYPASS_PREFIX_RE = re.compile(
    r"^(?:发文件|发送文件|传文件|查看文件|看文件|看内容|查看内容|全文|展开全文|查看全文|详情|查看详情)\s+.+$",
    re.DOTALL,
)
_HASH_BYPASS_PREFIX_RE = re.compile(r"^[#＃]([A-Za-z0-9_-]{6,36})\s+(.+)$", re.DOTALL)


_INTERROGATIVE_MARKERS = (
    "吗",
    "呢",
    "么",
    "是不是",
    "是否",
    "什么意思",
    "啥意思",
    "会怎样",
    "会怎么样",
    "怎么",
    "为何",
    "为什么",
    "能不能",
    "可以吗",
    "好不好",
    "要不要",
    "行不行",
)
_APPROVAL_INTENT_KEYWORDS = (
    "放行",
    "允许",
    "批准",
    "免审",
    "审批",
    "始终允许",
    "拒绝",
    "拦截",
    "禁止",
    "驳回",
    "allow",
    "approve",
    "session",
    "deny",
    "reject",
    "block",
)
_APPROVAL_INTERROGATIVE_REPLY = (
    "⚠️ 检测到疑问句，未执行审批或免审。"
    "如需操作请点击卡片按钮，或明确发送不含问号的指令（如「放行本次」「拒绝执行」）。"
)


def _is_interrogative_approval_text(raw_text: str) -> bool:
    """Return True if raw approval text is phrased as a question rather than an explicit command."""
    s = str(raw_text or "").strip()
    if not s:
        return False
    if s.endswith(("?", "？")) or s.rstrip("。.!！,，、 ").endswith(("?", "？")):
        return True
    low = s.lower()
    has_kw = any(k in low for k in _APPROVAL_INTENT_KEYWORDS)
    if not has_kw:
        return False
    if "?" in s or "？" in s:
        return True
    if any(m in low for m in _INTERROGATIVE_MARKERS):
        return True
    return False


def _is_system_bypass_command(text: str) -> bool:
    """Return True for explicit slash commands, read-only queries/file views, `#sid <readonly_cmd>`, or mobile DND commands."""
    # Do NOT strip `?`/`？` so interrogatives like "停止？" or "恢复审批？" do not bypass as imperative commands
    norm = str(text or "").strip().strip("。.!！,，、 ")
    if not norm:
        return False
    low = norm.lower()
    if low.startswith("/") or low in _SYSTEM_BYPASS_COMMANDS:
        return True
    if _SYSTEM_BYPASS_PREFIX_RE.match(norm):
        return True
    m_hash = _HASH_BYPASS_PREFIX_RE.match(norm)
    if m_hash:
        pref_low = m_hash.group(1).lower()
        if not pref_low.startswith(("apv_", "ask_")):
            rest = m_hash.group(2).strip().strip("。.!！,，、 ")
            if rest:
                rest_low = rest.lower()
                if (
                    rest_low.startswith("/")
                    or rest_low in _SYSTEM_BYPASS_COMMANDS
                    or bool(_SYSTEM_BYPASS_PREFIX_RE.match(rest))
                ):
                    return True
                from plan4_mobile_settings import parse_mobile_dnd_command

                if parse_mobile_dnd_command(rest)[0]:
                    return True
    from plan4_mobile_settings import parse_mobile_dnd_command

    if parse_mobile_dnd_command(norm)[0]:
        return True
    return False


_OPTION_PICK_RE = re.compile(r"^(?:选|选择|选项|第)?\s*([0-9]{1,2})\s*(?:个|项|号)?$")
_MULTI_OPT_ITEM = r"(?:选项|第)?\s*[0-9]{1,2}\s*(?:个|项|号)?"
_MULTI_OPT_SEP = r"(?:[\s,，、;；]+(?:(?:和|与|及|以及|跟|还有)\s*)?|\s*(?:和|与|及|以及|跟|还有)\s*)"
_MULTI_OPTION_PICK_RE = re.compile(
    rf"^(?:(?:选|选择)\s*)?{_MULTI_OPT_ITEM}(?:{_MULTI_OPT_SEP}{_MULTI_OPT_ITEM})+$"
)


def format_multi_select_example(option_count: int) -> str:
    """Return a valid in-range multi-select reply example for the given option count."""
    n = int(option_count or 0)
    if n <= 1:
        return "1"
    if n == 2:
        return "1,2"
    return "1,3"


def parse_multi_option_reply(norm: str, max_option: int) -> tuple[list[int], list[int]]:
    """Parse numeric or spoken Chinese multi-select choices into (valid_unique, out_of_range_unique)."""
    text = str(norm or "").strip().strip("。.!！,，、 ")
    if max_option <= 0 or not text or not _MULTI_OPTION_PICK_RE.match(text):
        return [], []
    parsed_nums = [int(tok) for tok in re.findall(r"[0-9]{1,2}", text)]
    if not parsed_nums:
        return [], []
    valid_unique: list[int] = []
    bad_unique: list[int] = []
    seen_valid: set[int] = set()
    seen_bad: set[int] = set()
    for n in parsed_nums:
        if 1 <= n <= max_option:
            if n not in seen_valid:
                seen_valid.add(n)
                valid_unique.append(n)
        else:
            if n not in seen_bad:
                seen_bad.add(n)
                bad_unique.append(n)
    return valid_unique, bad_unique


def _parse_multi_option_indices(norm: str, max_option: int) -> list[int]:
    """Parse numeric or spoken Chinese multi-select choices (e.g. '1,3', '选1和3', '第1和第3个', '选择1、2和4')."""
    valid_multi, bad_multi = parse_multi_option_reply(norm, max_option)
    if bad_multi:
        return []
    return valid_multi
_INLINE_GATE_REQ_RE = re.compile(
    r"^(?:(?:查看提问|查看问题|查看内容|展开提问|查看|展开|看)\s+)?[#＃]?((?:apv|ask)_[0-9a-fA-F]{6,24})(?:[\s:：,，]+(.*))?$",
    re.DOTALL | re.IGNORECASE,
)
_QUOTE_GATE_REQ_RE = re.compile(
    r"(?<![A-Za-z0-9_])((?:apv|ask)_[0-9a-fA-F]{6,24})(?![A-Za-z0-9_])",
    re.IGNORECASE,
)


def _extract_distinct_gate_req_ids(text: str) -> list[str]:
    """Extract distinct approval/ask request IDs in order (case-insensitive deduplication)."""
    if not text:
        return []
    return list(dict.fromkeys(m.lower() for m in _QUOTE_GATE_REQ_RE.findall(str(text))))


def _parse_inline_gate_req(user_raw: str) -> tuple[str, str]:
    """Parse an explicit inline `#apv_xxx ...` / `#ask_xxx ...` / `查看 ask_xxx` without stripping `?`/`？`."""
    s = str(user_raw or "").strip()
    if not s:
        return "", ""
    m_req = _INLINE_GATE_REQ_RE.match(s)
    if not m_req:
        # Handle trailing non-interrogative punctuation right after req_id (e.g. "查看 ask_12345678。")
        s_trim = s.rstrip("。.!！,，、 ")
        m_req = _INLINE_GATE_REQ_RE.match(s_trim)
        if not m_req:
            return "", ""
        s = s_trim
    req_id = m_req.group(1).lower()
    body = str(m_req.group(2) or "").strip()
    if s.startswith(("查看", "展开", "看")) and not body:
        body = "查看"
    return req_id, body


def _strip_prepended_quoted_prefix(raw: str, quoted_prefix: str) -> str:
    """Isolate the user's own message body if caller prepended `quoted_prefix + ' '` to `raw`."""
    q_pref_raw = str(quoted_prefix or "").strip()
    if not q_pref_raw:
        return raw
    cands = [q_pref_raw]
    if not q_pref_raw.startswith(("#", "＃")):
        cands.append(f"#{q_pref_raw}")
    raw_low = raw.lower()
    for cand in cands:
        cand_low = cand.lower()
        if raw_low.startswith(cand_low + " "):
            return raw[len(cand) :].strip()
        if raw_low == cand_low:
            return ""
    return raw


@dataclass
class PendingApproval:
    req_id: str
    conv_id: str
    chatid: str
    risk: dict[str, Any]
    workspace_name: str = ""
    conv_title: str = ""
    bot_id: str = ""
    timeout_sec: float = 120
    timeout_action: str = "deny"
    privacy_mode: bool = False
    created_at: float = field(default_factory=time.time)
    event: threading.Event = field(default_factory=threading.Event)
    status: str = "pending"  # "pending" | "allow" | "session" | "deny" | "timeout" | "handoff_desktop" | "shutdown"
    reason: str = ""
    responder_userid: str = ""
    resolved_at: float = 0.0
    card_task_id: str = ""
    session_confirm_requested_at: float = 0.0
    session_confirm_userid: str = ""
    session_confirm_exempt_until: float = 0.0

    @property
    def deadline(self) -> float:
        return float(self.created_at) + float(self.timeout_sec)


@dataclass
class PendingAsk:
    req_id: str
    question: str
    title: str
    context: str
    options: list[str]
    allow_free_text: bool
    chatid: str
    conv_id: str = ""
    workspace_name: str = ""
    bot_id: str = ""
    timeout_sec: float = 300
    privacy_mode: bool = False
    revealed: bool = False
    created_at: float = field(default_factory=time.time)
    event: threading.Event = field(default_factory=threading.Event)
    status: str = "pending"  # "pending" | "answered" | "cancelled" | "timeout" | "shutdown"
    answer: str = ""
    selected_index: int | None = None
    reply_mode: str = ""  # "card_button" | "vote_card" | "text_option" | "text_multi_option" | "voice_multi_option" | "text" | "voice"
    responder_userid: str = ""
    resolved_at: float = 0.0
    card_task_id: str = ""
    multi_select: bool = False
    selected_indices: list[int] = field(default_factory=list)
    source_kind: str = "ask"  # "ask" | "ask_question_sync"
    initiator_userid: str = ""
    chat_type: str = ""
    is_group: bool = False
    allow_group_collab: bool = False
    dm_revealed_users: set[str] = field(default_factory=set)
    public_revealed: bool = False
    public_reveal_confirm_userid: str = ""
    public_reveal_confirm_at: float = 0.0

    @property
    def deadline(self) -> float:
        return float(self.created_at) + float(self.timeout_sec)


class InteractiveGateManager:
    """Thread-safe coordinator for pending PreToolUse approvals and active /ask questions."""

    SESSION_EXEMPT_TTL_SEC: float = 8 * 3600.0
    PUBLIC_REVEAL_CONFIRM_TTL_SEC: float = 120.0
    TOMBSTONE_MAX_ENTRIES: int = 500
    TOMBSTONE_TTL_SEC: float = 24 * 3600.0

    def __init__(self, on_log: Callable[[str], None] | None = None) -> None:
        self._lock = threading.RLock()
        self._on_log = on_log or (lambda _m: None)
        self._approvals: dict[str, PendingApproval] = {}
        self._asks: dict[str, PendingAsk] = {}
        self._session_exempt_convs: dict[str, float] = {}
        self._session_exempt_bots: dict[str, str] = {}
        self._session_exempt_meta: dict[str, dict[str, Any]] = {}
        self._resolved_approval_tombstones: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._shutting_down: bool = False

    def _log(self, msg: str) -> None:
        try:
            self._on_log(msg)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Session exemption management ("本会话免审")
    # ------------------------------------------------------------------

    def _prune_expired_exemptions_unlocked(self, now: float | None = None) -> None:
        t_now = float(now if now is not None else time.time())
        ttl = float(self.SESSION_EXEMPT_TTL_SEC)
        if ttl <= 0:
            return
        for cid, granted_at in list(self._session_exempt_convs.items()):
            if (t_now - float(granted_at or 0.0)) > ttl:
                self._session_exempt_convs.pop(cid, None)
                self._session_exempt_bots.pop(cid, None)
                self._session_exempt_meta.pop(cid, None)
        for cid in list(self._session_exempt_meta.keys()):
            if cid not in self._session_exempt_convs:
                self._session_exempt_meta.pop(cid, None)

    def _exemption_bot_id_unlocked(self, cid: str) -> str:
        meta = self._session_exempt_meta.get(cid) or {}
        return str(meta.get("bot_id", self._session_exempt_bots.get(cid, "")) or "").strip()

    def is_session_exempt(
        self,
        conv_id: str,
        *,
        bot_id: str | None = None,
        chatid: str | None = None,
        allowed_users: set[str] | frozenset[str] | list[str] | tuple[str, ...] | None = None,
    ) -> bool:
        cid = str(conv_id or "").strip()
        if not cid:
            return False
        with self._lock:
            self._prune_expired_exemptions_unlocked()
            if cid not in self._session_exempt_convs:
                return False
            meta = self._session_exempt_meta.get(cid) or {}
            if bot_id is not None:
                rec_bot = str(meta.get("bot_id", self._session_exempt_bots.get(cid, "")) or "").strip()
                req_bot = str(bot_id or "").strip()
                if rec_bot != req_bot:
                    return False
            if chatid is not None:
                req_chat = str(chatid or "").strip()
                if req_chat:
                    rec_chat = str(meta.get("chatid") or "").strip()
                    if rec_chat and rec_chat != req_chat:
                        return False
            if allowed_users is not None:
                wl = {str(u).strip().lower() for u in allowed_users if str(u).strip()}
                if wl:
                    rec_grantor = str(meta.get("grantor_userid") or "").strip().lower()
                    if rec_grantor and rec_grantor != "desktop_user" and rec_grantor not in wl:
                        self._session_exempt_convs.pop(cid, None)
                        self._session_exempt_bots.pop(cid, None)
                        self._session_exempt_meta.pop(cid, None)
                        return False
            return True

    def grant_session_exempt(
        self,
        conv_id: str,
        bot_id: str = "",
        *,
        chatid: str = "",
        grantor_userid: str = "",
        workspace_name: str = "",
    ) -> None:
        cid = str(conv_id or "").strip()
        if not cid:
            return
        bid = str(bot_id or "").strip()
        chat_clean = str(chatid or "").strip()
        uid_clean = str(grantor_userid or "").strip()
        ws_clean = str(workspace_name or "").strip()
        now = time.time()
        with self._lock:
            self._prune_expired_exemptions_unlocked(now)
            self._session_exempt_convs[cid] = now
            self._session_exempt_bots[cid] = bid
            self._session_exempt_meta[cid] = {
                "conv_id": cid,
                "bot_id": bid,
                "chatid": chat_clean,
                "grantor_userid": uid_clean,
                "granted_at": now,
                "expires_at": now + float(self.SESSION_EXEMPT_TTL_SEC),
                "workspace_name": ws_clean,
            }

    def revoke_session_exempt(
        self,
        conv_id: str = "",
        *,
        bot_id: str | None = None,
        conv_prefix: str = "",
        all_bots: bool = False,
    ) -> int:
        cid = str(conv_id or "").strip()
        pref = str(conv_prefix or "").strip().lstrip("#＃").lower()
        with self._lock:
            self._prune_expired_exemptions_unlocked()
            if cid:
                self._session_exempt_bots.pop(cid, None)
                self._session_exempt_meta.pop(cid, None)
                return 1 if self._session_exempt_convs.pop(cid, None) is not None else 0
            if pref:
                targets = [k for k in list(self._session_exempt_convs.keys()) if k.lower().startswith(pref)]
                for k in targets:
                    self._session_exempt_convs.pop(k, None)
                    self._session_exempt_bots.pop(k, None)
                    self._session_exempt_meta.pop(k, None)
                return len(targets)
            if all_bots or bot_id is None:
                cnt = len(self._session_exempt_convs)
                self._session_exempt_convs.clear()
                self._session_exempt_bots.clear()
                self._session_exempt_meta.clear()
                return cnt
            bid = str(bot_id or "").strip()
            targets = [
                k for k in list(self._session_exempt_convs.keys())
                if self._exemption_bot_id_unlocked(k) == bid
            ]
            for k in targets:
                self._session_exempt_convs.pop(k, None)
                self._session_exempt_bots.pop(k, None)
                self._session_exempt_meta.pop(k, None)
            return len(targets)

    def list_session_exemption_records(
        self,
        *,
        bot_id: str | None = None,
        exclude_bot_id: str | None = None,
    ) -> list[dict[str, Any]]:
        t_now = time.time()
        filter_bot = str(bot_id or "").strip() if bot_id is not None else None
        excl_bot = str(exclude_bot_id or "").strip() if exclude_bot_id is not None else None
        with self._lock:
            self._prune_expired_exemptions_unlocked(t_now)
            out: list[dict[str, Any]] = []
            for cid, granted_at in self._session_exempt_convs.items():
                meta = self._session_exempt_meta.get(cid) or {}
                rec_bot = str(meta.get("bot_id", self._session_exempt_bots.get(cid, "")) or "").strip()
                if filter_bot is not None and rec_bot != filter_bot:
                    continue
                if excl_bot is not None and rec_bot == excl_bot:
                    continue
                g_at = float(granted_at or meta.get("granted_at") or 0.0)
                exp_at = float(meta.get("expires_at") or (g_at + float(self.SESSION_EXEMPT_TTL_SEC)))
                out.append(
                    {
                        "conv_id": cid,
                        "bot_id": rec_bot,
                        "chatid": str(meta.get("chatid") or "").strip(),
                        "grantor_userid": str(meta.get("grantor_userid") or "").strip(),
                        "granted_at": g_at,
                        "expires_at": exp_at,
                        "remaining_sec": max(0, int(exp_at - t_now)),
                        "workspace_name": str(meta.get("workspace_name") or "").strip(),
                    }
                )
            return out

    def list_session_exemptions(self, *, bot_id: str = "") -> list[str]:
        bid = str(bot_id or "").strip()
        with self._lock:
            self._prune_expired_exemptions_unlocked()
            if bid:
                return [
                    k for k in self._session_exempt_convs.keys()
                    if self._exemption_bot_id_unlocked(k) == bid
                ]
            return list(self._session_exempt_convs.keys())

    # ------------------------------------------------------------------
    # PreToolUse approvals & resolved tombstone cache
    # ------------------------------------------------------------------

    @staticmethod
    def _init_out_meta(out_meta: dict[str, Any] | None) -> None:
        if not isinstance(out_meta, dict):
            return
        out_meta.setdefault("is_private_gate", False)
        out_meta.setdefault("reveal_req_id", "")
        out_meta.setdefault("gate_kind", "")
        out_meta.setdefault("gate_req_id", "")

    @staticmethod
    def _set_out_meta(
        out_meta: dict[str, Any] | None,
        *,
        is_private_gate: bool | None = None,
        reveal_req_id: str | None = None,
        gate_kind: str | None = None,
        gate_req_id: str | None = None,
    ) -> None:
        if not isinstance(out_meta, dict):
            return
        if is_private_gate is not None:
            out_meta["is_private_gate"] = bool(is_private_gate)
        if reveal_req_id is not None:
            out_meta["reveal_req_id"] = str(reveal_req_id or "")
        if gate_kind is not None:
            out_meta["gate_kind"] = str(gate_kind or "")
        if gate_req_id is not None:
            out_meta["gate_req_id"] = str(gate_req_id or "")

    def _prune_tombstones_unlocked(self, now: float | None = None) -> None:
        t_now = float(now if now is not None else time.time())
        ttl = float(self.TOMBSTONE_TTL_SEC)
        if ttl > 0:
            for rid in list(self._resolved_approval_tombstones.keys()):
                rec = self._resolved_approval_tombstones.get(rid)
                if not isinstance(rec, dict) or (t_now - float(rec.get("resolved_at") or 0.0)) > ttl:
                    self._resolved_approval_tombstones.pop(rid, None)
        while len(self._resolved_approval_tombstones) > self.TOMBSTONE_MAX_ENTRIES:
            self._resolved_approval_tombstones.popitem(last=False)

    def _record_approval_tombstone_unlocked(
        self,
        item: PendingApproval,
        *,
        source: str = "",
        label: str = "",
    ) -> None:
        rid = str(item.req_id or "").strip().lower()
        if not rid:
            return
        t_now = float(item.resolved_at or time.time())
        eff_source = str(source or "").strip().lower()
        if not eff_source:
            if item.status == "timeout":
                eff_source = "timeout"
            elif item.status == "handoff_desktop":
                eff_source = "handoff"
            elif item.status == "shutdown":
                eff_source = "shutdown"
            elif str(item.responder_userid or "").strip() == "desktop_user":
                eff_source = "desktop"
            else:
                eff_source = "remote"
        rec: dict[str, Any] = {
            "req_id": item.req_id,
            "conv_id": item.conv_id,
            "chatid": item.chatid,
            "bot_id": item.bot_id,
            "status": str(item.status or "").strip().lower(),
            "source": eff_source,
            "timeout_action": str(item.timeout_action or "deny").strip().lower(),
            "responder_userid": str(item.responder_userid or "").strip(),
            "reason": str(item.reason or "").strip(),
            "label": str(label or "").strip(),
            "privacy_mode": bool(item.privacy_mode),
            "resolved_at": t_now,
        }
        self._resolved_approval_tombstones.pop(rid, None)
        self._resolved_approval_tombstones[rid] = rec
        self._prune_tombstones_unlocked(t_now)

    def _get_approval_tombstone_unlocked(self, req_id: str, now: float | None = None) -> dict[str, Any] | None:
        rid = str(req_id or "").strip().lower()
        if not rid:
            return None
        t_now = float(now if now is not None else time.time())
        self._prune_tombstones_unlocked(t_now)
        rec = self._resolved_approval_tombstones.get(rid)
        return dict(rec) if isinstance(rec, dict) else None

    def get_approval_tombstone(self, req_id: str) -> dict[str, Any] | None:
        """Return resolved tombstone metadata for an expired/handled approval, or None if unknown."""
        rid_raw = str(req_id or "").strip()
        rid = rid_raw.lower()
        if not rid:
            return None
        with self._lock:
            it = self._approvals.get(rid_raw) or self._approvals.get(rid)
            if it is not None and it.status == "pending":
                self._expire_approval_if_overdue_unlocked(it, pop_from_map=False)
            return self._get_approval_tombstone_unlocked(rid)

    def format_approval_invalid_label(self, req_id: str) -> tuple[str, str]:
        """Return `(card_title, short_replace_text_le_18_chars)` for an expired or already-handled approval."""
        tomb = self.get_approval_tombstone(req_id)
        if not tomb:
            return ("⚠️ 审批已失效", "审批已过期或失效")
        st = str(tomb.get("status") or "").strip().lower()
        src = str(tomb.get("source") or "").strip().lower()
        t_act = str(tomb.get("timeout_action") or "deny").strip().lower()
        if st == "timeout":
            if t_act == "ask":
                return ("⏱️ 审批已超时失效", "已超时转桌面确认")
            return ("⏱️ 审批已超时失效", "已超时自动拦截")
        if st == "allow":
            if src == "desktop":
                return ("🖥️ 审批已在电脑端处理", "已由电脑端放行")
            return ("✅ 审批已处理（卡已失效）", "已放行本次（卡已失效）")
        if st == "session":
            if src == "desktop":
                return ("🖥️ 审批已在电脑端处理", "已由电脑端开启免审")
            return ("🔓 审批已处理（卡已失效）", "已开启免审（卡已失效）")
        if st == "deny":
            if src == "desktop":
                return ("🖥️ 审批已在电脑端处理", "已由电脑端拒绝")
            return ("⛔ 审批已处理（卡已失效）", "已拒绝执行（卡已失效）")
        if st == "handoff_desktop":
            return ("🖥️ 已转电脑端确认", "已转电脑端确认")
        return ("⚠️ 审批已失效", "审批已过期或失效")

    def get_resolved_approval_info(self, req_id: str) -> dict[str, Any] | None:
        """Return structured resolved/expired approval tombstone dict, or None if unknown."""
        tomb = self.get_approval_tombstone(req_id)
        if not tomb:
            return None
        title, replace_text = self.format_approval_invalid_label(req_id)
        st = str(tomb.get("status") or "").strip().lower()
        src = str(tomb.get("source") or "").strip().lower()
        t_act = str(tomb.get("timeout_action") or "deny").strip().lower()
        reason = str(tomb.get("reason") or "").strip()
        if st == "timeout":
            detail = (
                "该审批已超时，已转交电脑端确认（本卡片已失效）"
                if t_act == "ask"
                else "该审批已超时并自动拦截高危操作（本卡片已失效）"
            )
        elif st == "allow":
            detail = (
                "该审批已由电脑端放行本次操作（本卡片已失效）"
                if src == "desktop"
                else "该审批已放行本次操作（本卡片已失效）"
            )
        elif st == "session":
            detail = (
                "该审批已由电脑端开启本会话免审（本卡片已失效）"
                if src == "desktop"
                else "该审批已开启本会话免审（本卡片已失效）"
            )
        elif st == "deny":
            detail = (
                "该审批已由电脑端拒绝执行（本卡片已失效）"
                if src == "desktop"
                else "该审批已拒绝执行（本卡片已失效）"
            )
        elif st == "handoff_desktop":
            detail = reason or "该审批已转交电脑端确认（本卡片已失效）"
        elif st == "shutdown":
            detail = reason or "推送助手正在退出，审批已失效"
        else:
            detail = reason or "该审批已结束或失效"
        return {
            "status": st,
            "title": title,
            "replace_text": replace_text[:18],
            "detail": detail,
            "source": src,
            "resolved_at": float(tomb.get("resolved_at") or 0.0),
        }

    def _expire_approval_if_overdue_unlocked(
        self,
        item: PendingApproval,
        now: float | None = None,
        *,
        pop_from_map: bool = False,
    ) -> bool:
        """Strictly enforce `t_now >= item.deadline` (ZERO grace) on a pending approval."""
        if item.status != "pending":
            return False
        t_now = float(now if now is not None else time.time())
        if t_now >= item.deadline:
            item.status = "timeout"
            if not item.reason:
                item.reason = "审批请求已超时"
            item.resolved_at = t_now
            self._record_approval_tombstone_unlocked(item, source="timeout")
            item.event.set()
            if pop_from_map:
                self._approvals.pop(item.req_id, None)
            return True
        return False

    def _expire_ask_if_overdue_unlocked(
        self,
        item: PendingAsk,
        now: float | None = None,
        *,
        pop_from_map: bool = False,
    ) -> bool:
        """Strictly enforce `t_now >= item.deadline` (ZERO grace) on a pending ask."""
        if item.status != "pending":
            return False
        t_now = float(now if now is not None else time.time())
        if t_now >= item.deadline:
            item.status = "timeout"
            item.resolved_at = t_now
            item.event.set()
            if pop_from_map:
                self._asks.pop(item.req_id, None)
            return True
        return False

    def _expire_overdue_strict_unlocked(self, now: float | None = None) -> None:
        """Strictly expire all pending approvals/asks with `t_now >= item.deadline` (ZERO grace)."""
        t_now = float(now if now is not None else time.time())
        for it in list(self._approvals.values()):
            if it.status == "pending":
                self._expire_approval_if_overdue_unlocked(it, t_now, pop_from_map=False)
        for it in list(self._asks.values()):
            if it.status == "pending":
                self._expire_ask_if_overdue_unlocked(it, t_now, pop_from_map=False)

    def _expire_overdue_pending_unlocked(self, now: float | None = None, grace_sec: float = 15.0) -> None:
        """Background GC helper ONLY for pruning abandoned/orphaned items (never for permitting resolution)."""
        t_now = float(now if now is not None else time.time())
        for it in list(self._approvals.values()):
            if it.status == "pending" and t_now >= (it.deadline + float(grace_sec)):
                it.status = "timeout"
                it.reason = "审批请求已过期"
                it.resolved_at = t_now
                self._record_approval_tombstone_unlocked(it, source="timeout")
                it.event.set()
        for it in list(self._asks.values()):
            if it.status == "pending" and t_now >= (it.deadline + float(grace_sec)):
                it.status = "timeout"
                it.resolved_at = t_now
                it.event.set()

    def _prune_stale_resolved_unlocked(self, max_age_sec: float = 600.0) -> None:
        now = time.time()
        self._expire_overdue_pending_unlocked(now)
        self._prune_expired_exemptions_unlocked(now)
        self._prune_tombstones_unlocked(now)
        for rid, it in list(self._approvals.items()):
            if it.status != "pending" and it.resolved_at > 0 and (now - it.resolved_at) > max_age_sec:
                self._approvals.pop(rid, None)
        for rid, it in list(self._asks.items()):
            if it.status != "pending" and it.resolved_at > 0 and (now - it.resolved_at) > max_age_sec:
                self._asks.pop(rid, None)

    def create_approval(
        self,
        *,
        conv_id: str,
        chatid: str,
        risk: dict[str, Any],
        workspace_name: str = "",
        conv_title: str = "",
        bot_id: str = "",
        timeout_sec: int = 120,
        timeout_action: str = "deny",
        privacy_mode: bool = False,
    ) -> PendingApproval:
        req_id = f"apv_{uuid.uuid4().hex[:10]}"
        item = PendingApproval(
            req_id=req_id,
            conv_id=str(conv_id or "").strip(),
            chatid=str(chatid or "").strip(),
            risk=dict(risk or {}),
            workspace_name=str(workspace_name or "").strip(),
            conv_title=str(conv_title or "").strip(),
            bot_id=str(bot_id or "").strip(),
            timeout_sec=max(10, int(timeout_sec)),
            timeout_action=str(timeout_action or "deny").strip().lower(),
            privacy_mode=bool(privacy_mode),
        )
        with self._lock:
            self._prune_stale_resolved_unlocked()
            if self._shutting_down:
                item.status = "shutdown"
                item.reason = "推送助手正在退出"
                item.resolved_at = time.time()
                self._record_approval_tombstone_unlocked(item, source="shutdown")
                item.event.set()
                return item
            self._approvals[req_id] = item
        return item

    def update_approval_bot_id(self, req_id: str, bot_id: str) -> None:
        bid = str(bot_id or "").strip()
        if not bid:
            return
        with self._lock:
            item = self._approvals.get(str(req_id or "").strip())
            if item is not None:
                item.bot_id = bid

    def update_ask_bot_id(self, req_id: str, bot_id: str) -> None:
        bid = str(bot_id or "").strip()
        if not bid:
            return
        with self._lock:
            item = self._asks.get(str(req_id or "").strip())
            if item is not None:
                item.bot_id = bid

    def cancel_pending_asks_on_pause(
        self,
        reason: str = "电脑端已暂停远程控制，主动提问已取消",
    ) -> list[PendingAsk]:
        """Immediately wake all in-flight pending /ask items when remote control is paused."""
        now = time.time()
        cancelled: list[PendingAsk] = []
        with self._lock:
            for ask in list(self._asks.values()):
                if ask.status == "pending":
                    ask.status = "cancelled"
                    ask.answer = ""
                    ask.resolved_at = now
                    ask.event.set()
                    cancelled.append(ask)
        if cancelled:
            self._log(f"已取消 {len(cancelled)} 项待回答主动提问：{reason}")
        return cancelled

    def cancel_approval(self, req_id: str, status: str = "error", reason: str = "") -> bool:
        """Cancel a still-pending approval (returns False if it was already resolved by user!)."""
        with self._lock:
            item = self._approvals.get(req_id)
            if item is None:
                return False
            if item.status != "pending":
                return False
            item.status = status
            item.reason = reason
            item.resolved_at = time.time()
            self._record_approval_tombstone_unlocked(item, source=str(status or "cancel"))
            self._approvals.pop(req_id, None)
            item.event.set()
            return True

    def handoff_pending_approvals_to_desktop(
        self,
        reason: str = "电脑端已暂停远程控制，高危操作已转回桌面确认",
    ) -> list[PendingApproval]:
        """Immediately wake all in-flight pending approvals and hand them off to desktop confirmation."""
        now = time.time()
        handed_off: list[PendingApproval] = []
        with self._lock:
            for item in list(self._approvals.values()):
                if item.status == "pending":
                    item.status = "handoff_desktop"
                    item.reason = reason
                    item.resolved_at = now
                    self._record_approval_tombstone_unlocked(item, source="handoff")
                    item.event.set()
                    handed_off.append(item)
        if handed_off:
            self._log(f"已将 {len(handed_off)} 项待处理高危审批转回电脑端确认：{reason}")
        return handed_off

    def wait_approval(
        self,
        req_id_or_item: str | PendingApproval,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        if isinstance(req_id_or_item, PendingApproval):
            item: PendingApproval | None = req_id_or_item
            req_id = item.req_id
        else:
            req_id = str(req_id_or_item or "").strip()
            with self._lock:
                item = self._approvals.get(req_id)
        if item is None:
            with self._lock:
                tomb = self._get_approval_tombstone_unlocked(req_id)
            if tomb is not None and tomb.get("status") == "timeout":
                return {
                    "request_id": str(tomb.get("req_id") or req_id),
                    "status": "timeout",
                    "reason": str(tomb.get("reason") or "审批请求已超时"),
                    "responder_userid": "",
                    "elapsed_sec": 0.0,
                    "conv_id": str(tomb.get("conv_id") or ""),
                }
            return {"status": "missing", "reason": "审批请求不存在", "elapsed_sec": 0.0}

        with self._lock:
            if item.status == "pending" and timeout_sec is not None and float(timeout_sec) > 0:
                item.timeout_sec = min(float(item.timeout_sec), float(timeout_sec))
            t_now = time.time()
            remaining_s = item.deadline - t_now
            if item.status == "pending" and remaining_s <= 0:
                item.status = "timeout"
                if not item.reason:
                    item.reason = "审批请求已超时"
                item.resolved_at = t_now
                self._record_approval_tombstone_unlocked(item, source="timeout")
                item.event.set()

        # Fast-reply safe: if already resolved before wait_approval() was entered, event.wait() is skipped!
        if not item.event.is_set() and remaining_s > 0:
            item.event.wait(timeout=max(0.005, remaining_s))
        with self._lock:
            if item.status == "pending":
                t_done = time.time()
                item.status = "timeout"
                if not item.reason:
                    item.reason = "审批请求已超时"
                item.resolved_at = t_done
                self._record_approval_tombstone_unlocked(item, source="timeout")
                item.event.set()
            self._approvals.pop(req_id, None)
            elapsed = max(0.0, (item.resolved_at or time.time()) - item.created_at)
            return {
                "request_id": item.req_id,
                "status": item.status,
                "reason": item.reason,
                "responder_userid": item.responder_userid,
                "elapsed_sec": round(elapsed, 2),
                "conv_id": item.conv_id,
            }

    def request_session_exempt_confirm(
        self,
        req_id: str,
        *,
        userid: str = "",
        chatid: str = "",
        bot_id: str = "",
    ) -> tuple[bool, str, PendingApproval | None, int]:
        """Step 1 of 2-step session exemption confirmation: validate live approval and arm confirmation."""
        rid = str(req_id or "").strip()
        clean_chat = str(chatid or "").strip()
        clean_bot = str(bot_id or "").strip()
        clean_uid = str(userid or "").strip()
        with self._lock:
            item = self._approvals.get(rid)
            if item is None or item.status != "pending":
                tomb = self._get_approval_tombstone_unlocked(rid)
                reason = self.format_approval_invalid_label(rid)[1] if tomb is not None else "该审批已超时或已处理"
                return False, reason, None, 0
            if clean_chat and item.chatid and item.chatid != clean_chat:
                return False, "无权操作其他会话的高危审批", None, 0
            if clean_bot and item.bot_id and item.bot_id != clean_bot:
                return False, "无权操作其他机器人的高危审批", None, 0
            t_now = time.time()
            if self._expire_approval_if_overdue_unlocked(item, t_now, pop_from_map=True):
                return False, self.format_approval_invalid_label(rid)[1], None, 0
            if not str(item.conv_id or "").strip():
                return (
                    False,
                    "当前审批未关联具体会话，无法开启本会话免审，请点击或回复「放行本次」/「拒绝执行」",
                    None,
                    0,
                )
            init_uid = str(item.session_confirm_userid or "").strip()
            if float(item.session_confirm_requested_at or 0.0) > 0.0 and init_uid:
                if (not clean_uid) or clean_uid.lower() != init_uid.lower():
                    return False, "无权操作：其他成员正在进行二次确认，仅原发起人可继续或取消", None, 0
            item.session_confirm_requested_at = t_now
            item.session_confirm_userid = clean_uid
            item.session_confirm_exempt_until = t_now + float(self.SESSION_EXEMPT_TTL_SEC)
            rem_sec = max(1, int(item.deadline - t_now))
            return True, "请二次确认", item, rem_sec

    def cancel_session_exempt_confirm(
        self,
        req_id: str,
        *,
        userid: str = "",
        chatid: str = "",
        bot_id: str = "",
    ) -> tuple[bool, str, PendingApproval | None, int]:
        """Cancel an armed Step 1 session exemption confirmation and return refreshed remaining seconds."""
        rid = str(req_id or "").strip()
        clean_chat = str(chatid or "").strip()
        clean_bot = str(bot_id or "").strip()
        clean_uid = str(userid or "").strip()
        with self._lock:
            item = self._approvals.get(rid)
            if item is None or item.status != "pending":
                tomb = self._get_approval_tombstone_unlocked(rid)
                reason = self.format_approval_invalid_label(rid)[1] if tomb is not None else "该审批已超时或已处理"
                return False, reason, None, 0
            if clean_chat and item.chatid and item.chatid != clean_chat:
                return False, "无权操作其他会话的高危审批", None, 0
            if clean_bot and item.bot_id and item.bot_id != clean_bot:
                return False, "无权操作其他机器人的高危审批", None, 0
            t_now = time.time()
            if self._expire_approval_if_overdue_unlocked(item, t_now, pop_from_map=True):
                return False, self.format_approval_invalid_label(rid)[1], None, 0
            init_uid = str(item.session_confirm_userid or "").strip()
            if float(item.session_confirm_requested_at or 0.0) > 0.0 and init_uid:
                if (not clean_uid) or clean_uid.lower() != init_uid.lower():
                    return False, "无权操作：仅发起二次确认的授权成员可取消免审确认", None, 0
            item.session_confirm_requested_at = 0.0
            item.session_confirm_userid = ""
            item.session_confirm_exempt_until = 0.0
            rem_sec = max(1, int(item.deadline - t_now))
            return True, "已返回审批选项", item, rem_sec

    def confirm_session_exempt(
        self,
        req_id: str,
        *,
        userid: str = "",
        chatid: str = "",
        bot_id: str = "",
        source: str = "card",
    ) -> tuple[bool, str, PendingApproval | None]:
        """Step 2 of 2-step session exemption confirmation: requires prior Step 1 request and strict deadline."""
        rid = str(req_id or "").strip()
        clean_chat = str(chatid or "").strip()
        clean_bot = str(bot_id or "").strip()
        clean_uid = str(userid or "").strip()
        with self._lock:
            item = self._approvals.get(rid)
            if item is None or item.status != "pending":
                tomb = self._get_approval_tombstone_unlocked(rid)
                reason = self.format_approval_invalid_label(rid)[1] if tomb is not None else "该审批已超时或已处理"
                return False, reason, None
            if clean_chat and item.chatid and item.chatid != clean_chat:
                return False, "无权操作其他会话的高危审批", None
            if clean_bot and item.bot_id and item.bot_id != clean_bot:
                return False, "无权操作其他机器人的高危审批", None
            t_now = time.time()
            if self._expire_approval_if_overdue_unlocked(item, t_now, pop_from_map=True):
                return False, self.format_approval_invalid_label(rid)[1], None
            if float(item.session_confirm_requested_at or 0.0) <= 0.0:
                return False, "请先点击「本会话免审」进入二次确认", None
            init_uid = str(item.session_confirm_userid or "").strip()
            if init_uid and (not clean_uid or clean_uid.lower() != init_uid.lower()):
                return False, "无权操作：仅发起二次确认的授权成员可完成免审确认", None
            return self.resolve_approval(
                rid,
                "session",
                responder_userid=clean_uid,
                chatid=clean_chat,
                bot_id=clean_bot,
                source=source,
            )

    def resolve_approval(
        self,
        req_id: str,
        decision: str,
        *,
        responder_userid: str = "",
        reason: str = "",
        chatid: str = "",
        bot_id: str = "",
        source: str = "",
    ) -> tuple[bool, str, PendingApproval | None]:
        dec = str(decision or "").strip().lower()
        if dec not in ("allow", "session", "deny", "handoff_desktop"):
            return False, "无效的审批指令", None
        rid = str(req_id or "").strip()
        clean_chat = str(chatid or "").strip()
        clean_bot = str(bot_id or "").strip()

        with self._lock:
            item = self._approvals.get(rid)
            if item is None or item.status != "pending":
                tomb = self._get_approval_tombstone_unlocked(rid)
                msg = self.format_approval_invalid_label(rid)[1] if tomb is not None else "该审批已超时或已处理"
                return False, msg, None
            if clean_chat and item.chatid and item.chatid != clean_chat:
                return False, "无权操作其他会话的高危审批", None
            if clean_bot and item.bot_id and item.bot_id != clean_bot:
                return False, "无权操作其他机器人的高危审批", None
            t_now = time.time()
            if self._expire_approval_if_overdue_unlocked(item, t_now, pop_from_map=True):
                return False, "该审批已超时失效", None
            effective_dec = dec
            downgraded_no_conv = False
            if dec == "session" and not str(item.conv_id or "").strip():
                effective_dec = "allow"
                downgraded_no_conv = True
            item.status = effective_dec
            item.responder_userid = str(responder_userid or "").strip()
            item.reason = str(reason or "").strip()
            item.resolved_at = t_now
            if effective_dec == "session" and item.conv_id:
                self.grant_session_exempt(
                    item.conv_id,
                    item.bot_id,
                    chatid=item.chatid,
                    grantor_userid=item.responder_userid,
                    workspace_name=item.workspace_name,
                )
            if downgraded_no_conv:
                res_label = "已放行本次（无会话ID，未开启免审）"
            elif effective_dec == "allow":
                res_label = "已放行本次"
            elif effective_dec == "session":
                res_label = "已开启本会话免审"
            elif effective_dec == "handoff_desktop":
                res_label = "已转桌面确认"
            else:
                res_label = "已拒绝执行"
            self._record_approval_tombstone_unlocked(item, source=source, label=res_label)
            # Keep item in self._approvals until wait_approval() consumes & cleans it up (fixes fast-reply race!)
            item.event.set()

        return True, res_label, item

    def _pending_approvals_for_chat(self, chatid: str, bot_id: str = "") -> list[PendingApproval]:
        clean = str(chatid or "").strip()
        bid = str(bot_id or "").strip()
        t_now = time.time()
        with self._lock:
            self._expire_overdue_strict_unlocked(t_now)
            cands = [
                it
                for it in self._approvals.values()
                if it.status == "pending"
                and t_now < it.deadline
                and (not it.chatid or it.chatid == clean)
                and (not bid or not it.bot_id or it.bot_id == bid)
            ]
            cands.sort(key=lambda x: x.created_at, reverse=True)
            return cands

    def _latest_pending_approval_for_chat(self, chatid: str, bot_id: str = "") -> PendingApproval | None:
        cands = self._pending_approvals_for_chat(chatid, bot_id=bot_id)
        return cands[0] if cands else None

    def get_pending_approval(self, req_id: str, chatid: str = "", bot_id: str = "") -> PendingApproval | None:
        rid = str(req_id or "").strip()
        clean = str(chatid or "").strip()
        bid = str(bot_id or "").strip()
        t_now = time.time()
        with self._lock:
            it = self._approvals.get(rid)
            if it is None or it.status != "pending":
                return None
            if self._expire_approval_if_overdue_unlocked(it, t_now, pop_from_map=False):
                return None
            if clean and it.chatid and it.chatid != clean:
                return None
            if bid and it.bot_id and it.bot_id != bid:
                return None
            return it

    @staticmethod
    def _format_local_expiry(ts: float | None) -> str:
        if ts is None:
            return ""
        try:
            return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M")
        except Exception:
            return ""

    def _format_approval_receipt(self, decision: str, resolved: PendingApproval, deny_reason: str = "") -> str:
        priv = bool(resolved.privacy_mode) or bool(load_config().get("privacy_mode", False))
        summary = str((resolved.risk or {}).get("summary") or "").strip()
        sid = resolved.conv_id[:8] if resolved.conv_id else ""
        if decision == "allow":
            if priv or not summary:
                return "✅ 已放行本次高危操作（隐私模式已隐藏详情）。" if priv else "✅ 已放行本次高危操作。"
            return f"✅ 已放行本次高危操作：\n`{summary}`"
        if decision == "session" and resolved.status == "allow":
            if priv or not summary:
                return (
                    "✅ 已放行本次高危操作（无会话ID，未开启免审；隐私模式已隐藏详情）。"
                    if priv
                    else "✅ 已放行本次高危操作（无会话ID，未开启免审）。"
                )
            return f"✅ 已放行本次高危操作（无会话ID，未开启免审）：\n`{summary}`"
        if decision == "session":
            exempt_until = (resolved.resolved_at or time.time()) + float(self.SESSION_EXEMPT_TTL_SEC)
            until_str = self._format_local_expiry(exempt_until)
            hint_parts: list[str] = []
            if sid:
                hint_parts.append(f"会话 #{sid}")
            if until_str:
                hint_parts.append(f"免审有效期至 {until_str}")
            hint_parts.append("随时发「恢复审批」收回")
            hint = f"（{'，'.join(hint_parts)}）"
            if priv or not summary:
                return f"🔓 已放行并开启本会话免审{hint}" + ("（隐私模式已隐藏详情）。" if priv else "。")
            return f"🔓 已放行并开启本会话免审{hint}：\n`{summary}`"
        reason_part = f"\n理由：{deny_reason}" if (deny_reason and not priv) else ""
        if priv or not summary:
            return f"⛔ 已拒绝执行该高危操作（隐私模式已隐藏详情）。" if priv else f"⛔ 已拒绝执行该高危操作。{reason_part}"
        return f"⛔ 已拒绝执行该高危操作：\n`{summary}`{reason_part}"

    def _resolve_approval_item_from_text(
        self,
        item: PendingApproval,
        raw_text: str,
        *,
        responder_userid: str = "",
        is_voice: bool = False,
        explicit_target: bool = False,
        out_meta: dict[str, Any] | None = None,
    ) -> tuple[bool, str]:
        self._init_out_meta(out_meta)
        raw_stripped = str(raw_text or "").strip()
        is_priv = bool(item.privacy_mode) or bool(load_config().get("privacy_mode", False))

        # Check raw trimmed text FIRST: interrogatives MUST NEVER approve, exempt, or deny!
        if raw_stripped and _is_interrogative_approval_text(raw_stripped):
            self._set_out_meta(
                out_meta,
                is_private_gate=is_priv,
                reveal_req_id="",
                gate_kind="approval",
                gate_req_id=item.req_id,
            )
            return True, _APPROVAL_INTERROGATIVE_REPLY

        # Do NOT strip `?`/`？` before matching approval words
        cleaned = raw_stripped.strip("。.!！,，、 ")
        low = cleaned.lower()
        if not low:
            if explicit_target:
                self._set_out_meta(
                    out_meta,
                    is_private_gate=is_priv,
                    reveal_req_id="",
                    gate_kind="approval",
                    gate_req_id=item.req_id,
                )
                return (
                    True,
                    f"⚠️ 请对审批 `{item.req_id}` 明确指令：回复 `#{item.req_id} 放行本次`、`#{item.req_id} 本会话免审` 或 `#{item.req_id} 拒绝执行`，或点击对应审批卡片。",
                )
            return False, ""

        # Step 1 of unified 2-step session exemption confirmation via text/voice (NEVER grant 1-step!)
        if low in _APPROVAL_SESSION_WORDS:
            self._set_out_meta(
                out_meta,
                is_private_gate=is_priv,
                reveal_req_id="",
                gate_kind="approval",
                gate_req_id=item.req_id,
            )
            ok_req, msg_req, req_item, rem_sec = self.request_session_exempt_confirm(
                item.req_id,
                userid=responder_userid,
                chatid=item.chatid,
                bot_id=item.bot_id,
            )
            if not ok_req or req_item is None:
                return True, f"⚠️ {msg_req}"

            exempt_until = float(req_item.session_confirm_exempt_until or 0.0) or (
                time.time() + float(self.SESSION_EXEMPT_TTL_SEC)
            )
            until_str = self._format_local_expiry(exempt_until)
            sid = req_item.conv_id[:8] if req_item.conv_id else ""
            if is_priv:
                proj_disp = "隐私模式已隐藏"
                conv_disp = f"#{sid}（隐私模式已隐藏标题）" if sid else "隐私模式已隐藏"
            else:
                proj_disp = req_item.workspace_name or "默认工作区"
                conv_disp = f"#{sid} {req_item.conv_title}".strip() if sid else (req_item.conv_title or "当前会话")

            if isinstance(out_meta, dict):
                try:
                    import wecom_cards as _wc

                    builder = getattr(_wc, "build_approval_session_confirm_card", None)
                    if callable(builder):
                        cfg_now = load_config()
                        card_kwargs: dict[str, Any] = {
                            "workspace_name": str(req_item.workspace_name or ""),
                            "conv_title": str(req_item.conv_title or ""),
                            "short_conv_id": sid,
                            "remaining_sec": rem_sec,
                            "expires_at": getattr(req_item, "deadline", None),
                            "privacy_mode": is_priv,
                            "include_workspace": bool(cfg_now.get("include_workspace", True)),
                        }
                        try:
                            sig_params = inspect.signature(builder).parameters
                        except (TypeError, ValueError):
                            sig_params = {}
                        if "exempt_until" in sig_params:
                            card_kwargs["exempt_until"] = exempt_until
                        built_card = builder(req_item.req_id, **card_kwargs)
                        if isinstance(built_card, dict):
                            out_meta["reply_card"] = built_card
                except Exception:
                    pass

            lines = [
                "⚠️ **二次确认：开启本会话免审**",
                f"• 项目：{proj_disp}",
                f"• 会话：{conv_disp}",
                f"• 审批编号：`{req_item.req_id}`（当前审批约剩 {rem_sec} 秒）",
                f"• 免审有效期至：{until_str}（开启后 8 小时内本会话高危操作将自动放行）",
                "• 撤销方式：随时发「恢复审批」收回",
                f"👉 请回复「确认免审」或「#{req_item.req_id} 确认免审」确认开启；"
                "或回复「放行本次」仅放行本次、「拒绝执行」拒绝、「取消免审确认」取消。",
            ]
            return True, "\n".join(lines)

        # Step 2 of unified 2-step session exemption confirmation via text/voice
        if low in _APPROVAL_SESSION_CONFIRM_WORDS:
            self._set_out_meta(
                out_meta,
                is_private_gate=is_priv,
                reveal_req_id="",
                gate_kind="approval",
                gate_req_id=item.req_id,
            )
            ok_cf, label_cf, resolved_cf = self.confirm_session_exempt(
                item.req_id,
                userid=responder_userid,
                chatid=item.chatid,
                bot_id=item.bot_id,
                source="voice" if is_voice else "text",
            )
            if not ok_cf or resolved_cf is None:
                return True, f"⚠️ {label_cf}"
            return True, self._format_approval_receipt("session", resolved_cf)

        # Cancel armed Step-1 confirmation via text/voice
        if low in _APPROVAL_SESSION_CANCEL_WORDS:
            self._set_out_meta(
                out_meta,
                is_private_gate=is_priv,
                reveal_req_id="",
                gate_kind="approval",
                gate_req_id=item.req_id,
            )
            ok_can, msg_can, _item_can, rem_can = self.cancel_session_exempt_confirm(
                item.req_id,
                userid=responder_userid,
                chatid=item.chatid,
                bot_id=item.bot_id,
            )
            if not ok_can:
                return True, f"⚠️ {msg_can}"
            return (
                True,
                f"↩️ 已取消免审二次确认（审批 `{item.req_id}` 仍待处理，约剩 {rem_can} 秒）。\n"
                "👉 请点击对应审批卡片，或明确回复「放行本次」「拒绝执行」。",
            )

        decision = ""
        deny_reason = ""
        if low in _APPROVAL_ALLOW_WORDS:
            decision = "allow"
        elif low in _APPROVAL_DENY_WORDS:
            decision = "deny"
        else:
            m_deny = re.match(r"^(?:拒绝|拒绝执行|拦截|驳回|deny|reject)\s+(.+)$", cleaned, re.IGNORECASE)
            if m_deny:
                decision = "deny"
                deny_reason = m_deny.group(1).strip()[:200]

        if not decision:
            if low in _APPROVAL_AMBIGUOUS_ACK_WORDS or explicit_target:
                self._set_out_meta(
                    out_meta,
                    is_private_gate=is_priv,
                    reveal_req_id="",
                    gate_kind="approval",
                    gate_req_id=item.req_id,
                )
                return (
                    True,
                    f"⚠️ 为防误批，高危操作审批不接受「{cleaned[:16]}」等通用应答词。\n"
                    f"👉 请点击对应审批卡片按钮，或明确回复「放行本次」「本会话免审」「拒绝执行」（多任务时请带编号如 `#{item.req_id} 放行本次`）。",
                )
            return False, ""

        self._set_out_meta(
            out_meta,
            is_private_gate=is_priv,
            reveal_req_id="",
            gate_kind="approval",
            gate_req_id=item.req_id,
        )
        ok, label, resolved = self.resolve_approval(
            item.req_id,
            decision,
            responder_userid=responder_userid,
            reason=deny_reason,
            source="voice" if is_voice else "text",
        )
        if not ok or resolved is None:
            return True, f"ℹ️ {label}。"
        return True, self._format_approval_receipt(decision, resolved, deny_reason=deny_reason)

    def try_resolve_approval_from_text(
        self,
        chatid: str,
        text: str,
        *,
        responder_userid: str = "",
        is_voice: bool = False,
        quoted_prefix: str = "",
        quoted_req_id: str = "",
        quoted_text: str = "",
        bot_id: str = "",
        out_meta: dict[str, Any] | None = None,
    ) -> tuple[bool, str]:
        self._init_out_meta(out_meta)
        apvs = self._pending_approvals_for_chat(chatid, bot_id=bot_id)
        if not apvs:
            return False, ""

        raw = str(text or "").strip()
        user_raw = _strip_prepended_quoted_prefix(raw, quoted_prefix)

        # 1. Explicit inline `#apv_xxx` / `#ask_xxx` takes precedence over any quoted target or multi-ID quote
        inline_req_id, inline_req_body = _parse_inline_gate_req(user_raw)
        if inline_req_id:
            if not inline_req_id.startswith("apv_"):
                return False, ""
            matched_r = [it for it in apvs if it.req_id.lower() == inline_req_id]
            if not matched_r:
                tomb = self.get_approval_tombstone(inline_req_id)
                self._set_out_meta(
                    out_meta,
                    is_private_gate=bool(load_config().get("privacy_mode", False))
                    or bool((tomb or {}).get("privacy_mode", False)),
                    gate_kind="approval",
                    gate_req_id=inline_req_id,
                )
                return True, f"ℹ️ 审批 `{inline_req_id}` 已超时或已处理，未改动其他待审批操作。"
            return self._resolve_approval_item_from_text(
                matched_r[0],
                inline_req_body,
                responder_userid=responder_userid,
                is_voice=is_voice,
                explicit_target=True,
                out_meta=out_meta,
            )

        # 2. Explicit inline `#conv_short_id` takes precedence over any quoted target or multi-ID quote
        inline_conv_pref = ""
        inline_conv_body = ""
        m_inline_hash = re.match(r"^[#＃]([A-Za-z0-9_-]{6,36})\s+(.+)$", user_raw, re.DOTALL)
        if m_inline_hash:
            cand_pref = m_inline_hash.group(1).lower()
            if not cand_pref.startswith(("apv_", "ask_")):
                inline_conv_pref = cand_pref
                inline_conv_body = m_inline_hash.group(2).strip()
        if inline_conv_pref:
            matched_c = [it for it in apvs if it.conv_id and it.conv_id.lower().startswith(inline_conv_pref)]
            if not matched_c:
                return False, ""
            if len(matched_c) > 1:
                self._set_out_meta(
                    out_meta,
                    is_private_gate=bool(load_config().get("privacy_mode", False))
                    or any(bool(it.privacy_mode) for it in matched_c),
                    gate_kind="",
                )
                return True, self._format_disambiguation_prompt(matched_c, [])
            return self._resolve_approval_item_from_text(
                matched_c[0],
                inline_conv_body,
                responder_userid=responder_userid,
                is_voice=is_voice,
                explicit_target=True,
                out_meta=out_meta,
            )

        # 3. Multi-ID quote refusal (defense-in-depth, even if only 1 pending approval remains!)
        quoted_gate_reqs = _extract_distinct_gate_req_ids(quoted_text)
        if len(quoted_gate_reqs) >= 2:
            asks = self._pending_asks_for_chat(chatid, bot_id=bot_id)
            self._set_out_meta(
                out_meta,
                is_private_gate=bool(load_config().get("privacy_mode", False))
                or any(bool(it.privacy_mode) for it in apvs)
                or any(bool(it.privacy_mode) for it in asks),
                gate_kind="",
            )
            refusal = (
                "⚠️ 引用消息包含多个待确认请求，不能自动选择其中一项（请勿直接引用汇总消息，未执行任何状态变更）。\n"
                + self._format_disambiguation_prompt(apvs, asks)
            )
            return True, refusal

        # 4. Quoted single req_id fallback
        target_req = str(quoted_req_id or "").strip().lower()
        if target_req:
            if not target_req.startswith("apv_"):
                return False, ""
            matched_r = [it for it in apvs if it.req_id.lower() == target_req]
            if not matched_r:
                tomb = self.get_approval_tombstone(target_req)
                self._set_out_meta(
                    out_meta,
                    is_private_gate=bool(load_config().get("privacy_mode", False))
                    or bool((tomb or {}).get("privacy_mode", False)),
                    gate_kind="approval",
                    gate_req_id=target_req,
                )
                return True, f"ℹ️ 审批 `{target_req}` 已超时或已处理，未改动其他待审批操作。"
            return self._resolve_approval_item_from_text(
                matched_r[0],
                user_raw,
                responder_userid=responder_userid,
                is_voice=is_voice,
                explicit_target=True,
                out_meta=out_meta,
            )

        # 5. Quoted conversation prefix fallback
        conv_pref = str(quoted_prefix or "").strip().lstrip("#＃").lower()
        if conv_pref:
            matched_c = [it for it in apvs if it.conv_id and it.conv_id.lower().startswith(conv_pref)]
            if not matched_c:
                return False, ""
            if len(matched_c) > 1:
                self._set_out_meta(
                    out_meta,
                    is_private_gate=bool(load_config().get("privacy_mode", False))
                    or any(bool(it.privacy_mode) for it in matched_c),
                    gate_kind="",
                )
                return True, self._format_disambiguation_prompt(matched_c, [])
            return self._resolve_approval_item_from_text(
                matched_c[0],
                user_raw,
                responder_userid=responder_userid,
                is_voice=is_voice,
                explicit_target=True,
                out_meta=out_meta,
            )

        if len(apvs) > 1:
            asks = self._pending_asks_for_chat(chatid, bot_id=bot_id)
            self._set_out_meta(
                out_meta,
                is_private_gate=bool(load_config().get("privacy_mode", False))
                or any(bool(it.privacy_mode) for it in apvs)
                or any(bool(it.privacy_mode) for it in asks),
                gate_kind="",
            )
            return True, self._format_disambiguation_prompt(apvs, asks)
        return self._resolve_approval_item_from_text(
            apvs[0],
            user_raw,
            responder_userid=responder_userid,
            is_voice=is_voice,
            explicit_target=False,
            out_meta=out_meta,
        )

    # ------------------------------------------------------------------
    # Active /ask user questions
    # ------------------------------------------------------------------

    def create_ask(
        self,
        *,
        question: str,
        title: str = "",
        context: str = "",
        options: list[str] | None = None,
        allow_free_text: bool = True,
        chatid: str = "",
        conv_id: str = "",
        workspace_name: str = "",
        bot_id: str = "",
        timeout_sec: int = 300,
        privacy_mode: bool = False,
        multi_select: bool = False,
        source_kind: str = "ask",
        initiator_userid: str = "",
        chat_type: str = "",
        is_group: bool = False,
        allow_group_collab: bool = False,
    ) -> PendingAsk:
        req_id = f"ask_{uuid.uuid4().hex[:10]}"
        clean_opts = [str(o).strip() for o in (options or []) if str(o or "").strip()]
        clean_source = str(source_kind or "ask").strip() or "ask"
        clean_chat_type = str(chat_type or "").strip().lower()
        eff_is_group = bool(is_group) or (clean_chat_type == "group")
        if eff_is_group and not clean_chat_type:
            clean_chat_type = "group"
        item = PendingAsk(
            req_id=req_id,
            question=str(question or "").strip(),
            title=str(title or "").strip() or "Agent 向你提问",
            context=str(context or "").strip(),
            options=clean_opts,
            allow_free_text=bool(allow_free_text),
            chatid=str(chatid or "").strip(),
            conv_id=str(conv_id or "").strip(),
            workspace_name=str(workspace_name or "").strip(),
            bot_id=str(bot_id or "").strip(),
            timeout_sec=max(15, int(timeout_sec)),
            privacy_mode=bool(privacy_mode),
            multi_select=bool(multi_select),
            source_kind=clean_source,
            initiator_userid=str(initiator_userid or "").strip(),
            chat_type=clean_chat_type,
            is_group=eff_is_group,
            allow_group_collab=bool(allow_group_collab),
        )
        with self._lock:
            self._prune_stale_resolved_unlocked()
            if self._shutting_down:
                item.status = "shutdown"
                item.resolved_at = time.time()
                item.event.set()
                return item
            self._asks[req_id] = item
        return item

    def cancel_ask(self, req_id: str, status: str = "error") -> bool:
        """Cancel a still-pending ask (returns False if already answered/cancelled!)."""
        with self._lock:
            item = self._asks.get(req_id)
            if item is None:
                return False
            if item.status != "pending":
                return False
            item.status = status
            item.resolved_at = time.time()
            self._asks.pop(req_id, None)
            item.event.set()
            return True

    def get_pending_ask(self, req_id: str, chatid: str = "", bot_id: str = "") -> PendingAsk | None:
        rid = str(req_id or "").strip()
        clean = str(chatid or "").strip()
        bid = str(bot_id or "").strip()
        t_now = time.time()
        with self._lock:
            it = self._asks.get(rid)
            if it is None or it.status != "pending":
                return None
            if self._expire_ask_if_overdue_unlocked(it, t_now, pop_from_map=False):
                return None
            if clean and it.chatid and it.chatid != clean:
                return None
            if bid and it.bot_id and it.bot_id != bid:
                return None
            return it

    def wait_ask(
        self,
        req_id_or_item: str | PendingAsk,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        if isinstance(req_id_or_item, PendingAsk):
            item: PendingAsk | None = req_id_or_item
            req_id = item.req_id
        else:
            req_id = str(req_id_or_item or "").strip()
            with self._lock:
                item = self._asks.get(req_id)
        if item is None:
            return {"ok": False, "status": "missing", "answer": "", "error": "提问请求不存在"}

        with self._lock:
            if item.status == "pending" and timeout_sec is not None and float(timeout_sec) > 0:
                item.timeout_sec = min(float(item.timeout_sec), float(timeout_sec))
            wait_s = float(item.timeout_sec)
            t_now = time.time()
            remaining_s = item.deadline - t_now
            if item.status == "pending" and remaining_s <= 0:
                item.status = "timeout"
                item.resolved_at = t_now
                item.event.set()
        # Fast-reply safe: if already answered before wait_ask() was entered, event.wait() is skipped!
        if not item.event.is_set() and remaining_s > 0:
            item.event.wait(timeout=max(0.005, remaining_s))
        with self._lock:
            if item.status == "pending":
                item.status = "timeout"
                item.resolved_at = time.time()
                item.event.set()
            self._asks.pop(req_id, None)
            elapsed = max(0.0, (item.resolved_at or time.time()) - item.created_at)
            res: dict[str, Any] = {
                "ok": item.status == "answered",
                "status": item.status,
                "request_id": item.req_id,
                "answer": item.answer,
                "selected_index": item.selected_index,
                "selected_indices": list(item.selected_indices),
                "multi_select": bool(item.multi_select),
                "reply_mode": item.reply_mode,
                "responder_userid": item.responder_userid,
                "elapsed_sec": round(elapsed, 2),
            }
            if item.status == "timeout":
                res["error"] = f"等待企业微信回复超时（{int(wait_s)} 秒）"
            elif item.status == "cancelled":
                res["error"] = "用户取消了本次提问"
            elif item.status == "shutdown":
                res["error"] = "推送助手正在关闭，提问已中止"
            return res

    @staticmethod
    def _is_user_authorized_for_ask_unlocked(item: PendingAsk, responder_userid: str) -> bool:
        if (not item.is_group) or item.allow_group_collab or (not str(item.initiator_userid or "").strip()):
            return True
        uid = str(responder_userid or "").strip()
        if not uid:
            return False
        return uid.lower() == str(item.initiator_userid or "").strip().lower()

    @staticmethod
    def _is_chat_authorized_for_ask_unlocked(item: PendingAsk, clean_chat: str, responder_userid: str) -> bool:
        if (not clean_chat) or (not item.chatid) or (item.chatid == clean_chat):
            return True
        uid = str(responder_userid or "").strip().lower()
        if item.is_group and uid and clean_chat.lower() == uid and uid in item.dm_revealed_users:
            return True
        return False

    @staticmethod
    def _is_ask_revealed_for_user_unlocked(item: PendingAsk, responder_userid: str) -> bool:
        if not item.privacy_mode:
            return True
        if not item.revealed:
            return False
        if not item.is_group:
            return True
        if item.public_revealed:
            return True
        if not item.dm_revealed_users:
            return True
        uid = str(responder_userid or "").strip().lower()
        return bool(uid and uid in item.dm_revealed_users)

    def _find_dm_revealed_group_ask(
        self,
        req_id: str,
        chatid: str,
        responder_userid: str,
        bot_id: str = "",
    ) -> PendingAsk | None:
        rid = str(req_id or "").strip().lower()
        clean_chat = str(chatid or "").strip().lower()
        uid = str(responder_userid or "").strip().lower()
        bid = str(bot_id or "").strip()
        if not rid or not clean_chat or not uid or clean_chat != uid:
            return None
        t_now = time.time()
        with self._lock:
            self._expire_overdue_strict_unlocked(t_now)
            for it in self._asks.values():
                if (
                    it.status == "pending"
                    and t_now < it.deadline
                    and it.req_id.lower() == rid
                    and it.is_group
                    and uid in it.dm_revealed_users
                    and (not bid or not it.bot_id or it.bot_id == bid)
                ):
                    return it
        return None

    def resolve_ask_button(
        self,
        req_id: str,
        choice_token: str,
        *,
        responder_userid: str = "",
        chatid: str = "",
        bot_id: str = "",
    ) -> tuple[bool, str, PendingAsk | None]:
        tok = str(choice_token or "").strip().lower()
        clean_chat = str(chatid or "").strip()
        clean_bot = str(bot_id or "").strip()
        with self._lock:
            item = self._asks.get(str(req_id or "").strip())
            if item is None or item.status != "pending":
                return False, "该提问已超时或已回答", None
            if not self._is_chat_authorized_for_ask_unlocked(item, clean_chat, responder_userid):
                return False, "无权操作其他会话的主动提问", None
            if clean_bot and item.bot_id and item.bot_id != clean_bot:
                return False, "无权操作其他机器人的主动提问", None
            t_now = time.time()
            if self._expire_ask_if_overdue_unlocked(item, t_now, pop_from_map=False):
                return False, "该提问已超时失效", None
            if item.is_group and not self._is_user_authorized_for_ask_unlocked(item, responder_userid):
                return False, "无权操作：仅提问发起人可作答", None

            if tok == "cancel":
                item.status = "cancelled"
                item.responder_userid = str(responder_userid or "").strip()
                item.reply_mode = "card_button"
                item.resolved_at = t_now
                # Keep item in self._asks until wait_ask() consumes & cleans it up (fixes fast-reply race!)
                item.event.set()
                cancel_msg = "已转回电脑端" if item.source_kind == "ask_question_sync" else "已取消提问"
                return True, cancel_msg, item

            if item.privacy_mode and not self._is_ask_revealed_for_user_unlocked(item, responder_userid):
                return False, "请先查看并展开提问内容后再作答", None

            if item.multi_select:
                return (
                    False,
                    f"该题为多选题，请回复如 {format_multi_select_example(len(item.options))} 或在多选卡片勾选后提交",
                    None,
                )

            if not tok.isdigit():
                return False, "无效的选项", None
            idx = int(tok)
            if not (1 <= idx <= len(item.options)):
                return False, "该选项已失效", None

            chosen = item.options[idx - 1]
            item.status = "answered"
            item.answer = chosen
            item.selected_index = idx
            item.selected_indices = [idx]
            item.reply_mode = "card_button"
            item.responder_userid = str(responder_userid or "").strip()
            item.resolved_at = t_now
            item.event.set()

        if self._is_ask_private(item):
            return True, "已提交（隐私保护）", item
        short = _norm_ws_preview(chosen, 14)
        return True, f"已选：{short}", item

    def resolve_ask_multi_select(
        self,
        req_id: str,
        indices: list[int],
        *,
        responder_userid: str = "",
        chatid: str = "",
        bot_id: str = "",
    ) -> tuple[bool, str, PendingAsk | None]:
        """Resolve a pending /ask item from a vote_interaction multi-select submission."""
        clean_chat = str(chatid or "").strip()
        clean_bot = str(bot_id or "").strip()
        with self._lock:
            item = self._asks.get(str(req_id or "").strip())
            if item is None or item.status != "pending":
                return False, "该提问已超时或已回答", None
            if not self._is_chat_authorized_for_ask_unlocked(item, clean_chat, responder_userid):
                return False, "无权操作其他会话的主动提问", None
            if clean_bot and item.bot_id and item.bot_id != clean_bot:
                return False, "无权操作其他机器人的主动提问", None
            t_now = time.time()
            if self._expire_ask_if_overdue_unlocked(item, t_now, pop_from_map=False):
                return False, "该提问已超时失效", None
            if item.is_group and not self._is_user_authorized_for_ask_unlocked(item, responder_userid):
                return False, "无权操作：仅提问发起人可作答", None
            if item.privacy_mode and not self._is_ask_revealed_for_user_unlocked(item, responder_userid):
                return False, "请先查看并展开提问内容后再作答", None

            valid_indices: list[int] = []
            seen_indices: set[int] = set()
            if isinstance(indices, (list, tuple)):
                for raw_idx in indices:
                    if isinstance(raw_idx, bool) or not isinstance(raw_idx, int):
                        continue
                    if 1 <= raw_idx <= len(item.options) and raw_idx not in seen_indices:
                        seen_indices.add(raw_idx)
                        valid_indices.append(raw_idx)
            if not valid_indices:
                return False, "请至少选择一个有效选项", None
            if (not item.multi_select) and len(valid_indices) > 1:
                return False, "该提问为单选题，请只选择 1 项", None

            chosen_items = [item.options[i - 1] for i in valid_indices]
            item.status = "answered"
            item.selected_indices = list(valid_indices)
            item.selected_index = valid_indices[0]
            item.answer = chosen_items[0] if len(chosen_items) == 1 else "；".join(chosen_items)
            item.reply_mode = "vote_card"
            item.responder_userid = str(responder_userid or "").strip()
            item.resolved_at = t_now
            item.event.set()

        if self._is_ask_private(item):
            return True, "已提交（隐私保护）", item
        if len(valid_indices) == 1:
            short = _norm_ws_preview(chosen_items[0], 12)
            return True, f"已选：{short}", item
        return True, f"已选 {len(valid_indices)} 项", item

    @staticmethod
    def _is_ask_private(item: PendingAsk) -> bool:
        return bool(item.privacy_mode) or bool(load_config().get("privacy_mode", False))

    def _pending_asks_for_chat(self, chatid: str, bot_id: str = "") -> list[PendingAsk]:
        clean = str(chatid or "").strip()
        bid = str(bot_id or "").strip()
        t_now = time.time()
        with self._lock:
            self._expire_overdue_strict_unlocked(t_now)
            cands = [
                it
                for it in self._asks.values()
                if it.status == "pending"
                and t_now < it.deadline
                and (not it.chatid or it.chatid == clean)
                and (not bid or not it.bot_id or it.bot_id == bid)
            ]
            cands.sort(key=lambda x: x.created_at, reverse=True)
            return cands

    def _latest_pending_ask_for_chat(self, chatid: str, bot_id: str = "") -> PendingAsk | None:
        cands = self._pending_asks_for_chat(chatid, bot_id=bot_id)
        return cands[0] if cands else None

    def mark_ask_revealed(self, req_id: str, *, userid: str = "", target: str = "chat") -> bool:
        """Commit revealed state ONLY after the full question text has been delivered to WeCom."""
        rid = str(req_id or "").strip()
        if not rid:
            return False
        clean_uid = str(userid or "").strip().lower()
        clean_target = str(target or "chat").strip().lower()
        t_now = time.time()
        with self._lock:
            item = self._asks.get(rid)
            if item is None or item.status != "pending":
                return False
            if self._expire_ask_if_overdue_unlocked(item, t_now, pop_from_map=False):
                return False
            if clean_target == "dm":
                if clean_uid:
                    item.dm_revealed_users.add(clean_uid)
                item.revealed = True
            elif clean_target in ("group", "public"):
                item.public_revealed = True
                item.revealed = True
                item.public_reveal_confirm_userid = ""
                item.public_reveal_confirm_at = 0.0
            else:
                item.revealed = True
            return True

    def request_ask_public_reveal_confirm(
        self,
        req_id: str,
        *,
        userid: str = "",
        chatid: str = "",
        bot_id: str = "",
    ) -> tuple[bool, str, PendingAsk | None]:
        """Step 1 of 2-step group public reveal confirmation for a private ask."""
        rid = str(req_id or "").strip()
        clean_chat = str(chatid or "").strip()
        clean_bot = str(bot_id or "").strip()
        clean_uid = str(userid or "").strip()
        t_now = time.time()
        with self._lock:
            item = self._asks.get(rid)
            if item is None or item.status != "pending":
                return False, "该提问已超时或已结束", None
            if clean_chat and item.chatid and item.chatid != clean_chat:
                return False, "无权查看其他会话的提问", None
            if clean_bot and item.bot_id and item.bot_id != clean_bot:
                return False, "无权查看其他机器人的提问", None
            if self._expire_ask_if_overdue_unlocked(item, t_now, pop_from_map=False):
                return False, "该提问已超时失效", None
            if item.is_group and not self._is_user_authorized_for_ask_unlocked(item, clean_uid):
                return False, "⚠️ 无权查看：仅提问发起人可公开展示该私密提问。", None
            if not clean_uid:
                return False, "⚠️ 无法识别操作成员，无法发起群内公开确认。", None
            cur_uid = str(item.public_reveal_confirm_userid or "").strip()
            cur_at = float(item.public_reveal_confirm_at or 0.0)
            if cur_at > 0.0 and (t_now - cur_at) <= float(self.PUBLIC_REVEAL_CONFIRM_TTL_SEC) and cur_uid:
                if cur_uid.lower() != clean_uid.lower():
                    return False, "无权操作：其他成员正在确认群内公开，请等待其完成或取消", None
            item.public_reveal_confirm_userid = clean_uid
            item.public_reveal_confirm_at = t_now
            return True, "请二次确认：确认后将在当前群聊公开展示私密提问内容（120秒内有效）", item

    def confirm_ask_public_reveal(
        self,
        req_id: str,
        *,
        userid: str = "",
        chatid: str = "",
        bot_id: str = "",
        commit: bool = False,
    ) -> tuple[bool, str, PendingAsk | None]:
        """Step 2 of 2-step group public reveal confirmation (120s TTL, same user required)."""
        rid = str(req_id or "").strip()
        clean_chat = str(chatid or "").strip()
        clean_bot = str(bot_id or "").strip()
        clean_uid = str(userid or "").strip()
        t_now = time.time()
        with self._lock:
            item = self._asks.get(rid)
            if item is None or item.status != "pending":
                return False, "该提问已超时或已结束", None
            if clean_chat and item.chatid and item.chatid != clean_chat:
                return False, "无权查看其他会话的提问", None
            if clean_bot and item.bot_id and item.bot_id != clean_bot:
                return False, "无权查看其他机器人的提问", None
            if self._expire_ask_if_overdue_unlocked(item, t_now, pop_from_map=False):
                return False, "该提问已超时失效", None
            if item.is_group and not self._is_user_authorized_for_ask_unlocked(item, clean_uid):
                return False, "⚠️ 无权查看：仅提问发起人可确认公开该私密提问。", None
            armed_at = float(item.public_reveal_confirm_at or 0.0)
            armed_uid = str(item.public_reveal_confirm_userid or "").strip()
            if armed_at <= 0.0 or not armed_uid:
                return False, "请先发起「群内公开」二次确认后再确认公开", None
            if (t_now - armed_at) > float(self.PUBLIC_REVEAL_CONFIRM_TTL_SEC):
                item.public_reveal_confirm_at = 0.0
                item.public_reveal_confirm_userid = ""
                return False, "群内公开二次确认已超时（超过 120 秒），请重新发起", None
            if (not clean_uid) or clean_uid.lower() != armed_uid.lower():
                return False, "无权操作：仅发起群内公开确认的同一成员可完成确认", None
            reveal_text = self.format_ask_reveal_text(item, commit=False)
            if commit:
                item.public_revealed = True
                item.revealed = True
                item.public_reveal_confirm_at = 0.0
                item.public_reveal_confirm_userid = ""
            return True, reveal_text, item

    def cancel_ask_public_reveal_confirm(
        self,
        req_id: str,
        *,
        userid: str = "",
        chatid: str = "",
        bot_id: str = "",
    ) -> tuple[bool, str, PendingAsk | None]:
        """Cancel an armed Step-1 group public reveal confirmation."""
        rid = str(req_id or "").strip()
        clean_chat = str(chatid or "").strip()
        clean_bot = str(bot_id or "").strip()
        clean_uid = str(userid or "").strip()
        t_now = time.time()
        with self._lock:
            item = self._asks.get(rid)
            if item is None or item.status != "pending":
                return False, "该提问已超时或已结束", None
            if clean_chat and item.chatid and item.chatid != clean_chat:
                return False, "无权操作其他会话的提问", None
            if clean_bot and item.bot_id and item.bot_id != clean_bot:
                return False, "无权操作其他机器人的提问", None
            if self._expire_ask_if_overdue_unlocked(item, t_now, pop_from_map=False):
                return False, "该提问已超时失效", None
            armed_at = float(item.public_reveal_confirm_at or 0.0)
            armed_uid = str(item.public_reveal_confirm_userid or "").strip()
            if armed_at > 0.0 and armed_uid and (t_now - armed_at) <= float(self.PUBLIC_REVEAL_CONFIRM_TTL_SEC):
                if (not clean_uid) or clean_uid.lower() != armed_uid.lower():
                    return False, "无权操作：仅发起群内公开确认的成员可取消", None
            item.public_reveal_confirm_at = 0.0
            item.public_reveal_confirm_userid = ""
            return True, "已取消群内公开确认", item

    def reveal_ask(
        self,
        req_id: str,
        *,
        chatid: str = "",
        bot_id: str = "",
        userid: str = "",
        target: str = "auto",
        commit: bool = True,
    ) -> tuple[bool, str, PendingAsk | None]:
        """Reveal a privacy-masked pending /ask item on explicit user card click or text command."""
        rid = str(req_id or "").strip()
        clean_chat = str(chatid or "").strip()
        clean_bot = str(bot_id or "").strip()
        clean_uid = str(userid or "").strip()
        clean_target = str(target or "auto").strip().lower()
        t_now = time.time()
        with self._lock:
            item = self._asks.get(rid)
            if item is None or item.status != "pending":
                return False, "该提问已超时或已结束", None
            if clean_chat and item.chatid and item.chatid != clean_chat:
                allow_dm_self = bool(
                    item.is_group
                    and clean_uid
                    and clean_chat.lower() == clean_uid.lower()
                    and self._is_user_authorized_for_ask_unlocked(item, clean_uid)
                )
                if not allow_dm_self:
                    return False, "无权查看其他会话的提问", None
            if clean_bot and item.bot_id and item.bot_id != clean_bot:
                return False, "无权查看其他机器人的提问", None
            if self._expire_ask_if_overdue_unlocked(item, t_now, pop_from_map=False):
                return False, "该提问已超时失效", None
            if item.is_group and clean_uid and not self._is_user_authorized_for_ask_unlocked(item, clean_uid):
                return False, "⚠️ 无权查看：仅提问发起人可查看该私密提问。", None
            text_out = self.format_ask_reveal_text(item, commit=False)
            if commit:
                eff_target = "dm" if clean_target == "dm" else ("group" if clean_target in ("public", "group") else "chat")
                self.mark_ask_revealed(rid, userid=clean_uid, target=eff_target)
        return True, text_out, item

    def format_ask_reveal_text(self, item: PendingAsk, *, commit: bool = True) -> str:
        """Render full /ask question details on explicit user request (used in privacy mode)."""
        if commit:
            with self._lock:
                item.revealed = True
        sid = item.conv_id[:8] if item.conv_id else ""
        ws_tag = f" · 📁{item.workspace_name}" if item.workspace_name else ""
        sid_tag = f" (#{sid})" if sid else ""
        collab_tag = "（群内授权成员可答）" if (item.is_group and item.allow_group_collab) else ""
        lines = [f"❓ **{item.title}**{ws_tag}{sid_tag}{collab_tag} · `{item.req_id}`"]
        if item.context:
            lines.append(f"> {item.context}")
        lines.append(f"\n{item.question}")
        if item.options:
            lines.append("")
            for idx, opt in enumerate(item.options, 1):
                lines.append(f"{idx}. {opt}")
        rem = max(1, int(item.deadline - time.time()))
        ex_multi = format_multi_select_example(len(item.options))
        if item.options and item.multi_select:
            if item.allow_free_text:
                lines.append(
                    f"\n👉 可多选，回复如 `#{item.req_id} {ex_multi}`、自由内容或点击卡片提交（约剩 {rem} 秒，回复「取消提问」放弃）"
                )
            else:
                lines.append(
                    f"\n👉 可多选，回复如 `#{item.req_id} {ex_multi}`（范围 1~{len(item.options)}）或点击卡片提交（约剩 {rem} 秒，回复「取消提问」放弃）"
                )
        elif item.options and item.allow_free_text:
            lines.append(f"\n👉 回复 `#{item.req_id} 序号/内容` 或直接回复作答（约剩 {rem} 秒，回复「取消提问」放弃）")
        elif item.options:
            lines.append(f"\n👉 回复 `#{item.req_id} 1~{len(item.options)}` 或点击卡片作答（约剩 {rem} 秒，回复「取消提问」放弃）")
        else:
            lines.append(f"\n👉 请直接回复文字/语音（多任务时请带 `#{item.req_id}`，约剩 {rem} 秒，回复「取消提问」放弃）")
        return "\n".join(lines)

    def _resolve_ask_item_from_text(
        self,
        item: PendingAsk,
        effective_text: str,
        *,
        responder_userid: str = "",
        is_voice: bool = False,
        explicit_target: bool = False,
        allow_system_bypass: bool | None = None,
        commit_reveal: bool = True,
        chatid: str = "",
        chat_type: str = "",
        out_meta: dict[str, Any] | None = None,
    ) -> tuple[bool, str]:
        self._init_out_meta(out_meta)
        # Do NOT strip `?`/`？` before matching cancel words or option pickers (e.g. "取消？" / "1？")
        raw_eff = str(effective_text or "").strip()
        norm = raw_eff.strip("。.!！,，、 ")
        low = norm.lower()
        priv_ask = self._is_ask_private(item)
        clean_chat = str(chatid or "").strip()
        clean_uid = str(responder_userid or "").strip()
        eff_is_group = (str(chat_type or "").strip().lower() == "group") or bool(item.is_group)
        in_dm_for_group_ask = bool(
            item.is_group
            and clean_chat
            and item.chatid
            and clean_chat != item.chatid
            and clean_uid
            and clean_chat.lower() == clean_uid.lower()
            and str(chat_type or "").strip().lower() != "group"
        )
        in_group_surface = eff_is_group and (not in_dm_for_group_ask)

        # Issue 6: In group chats, never hijack unaddressed bare text as an ask answer.
        # Allow bare reveal commands ("查看") only for private asks so they safely route to DM.
        if in_group_surface and (not explicit_target):
            if not (low in _ASK_REVEAL_WORDS and bool(item.privacy_mode)):
                return False, ""

        # Enforce group initiator authorization before revealing or answering any group ask.
        if eff_is_group and not self._is_user_authorized_for_ask_unlocked(item, clean_uid):
            self._set_out_meta(
                out_meta,
                is_private_gate=priv_ask,
                reveal_req_id="",
                gate_kind="ask",
                gate_req_id=item.req_id,
            )
            if low in _ASK_REVEAL_WORDS and bool(item.privacy_mode):
                return True, "⚠️ 无权查看：仅提问发起人可查看该私密提问。"
            return True, "⚠️ 无权操作：该提问仅限发起人作答。"

        if not norm:
            if explicit_target:
                t_now = time.time()
                with self._lock:
                    cur = self._asks.get(item.req_id)
                    if cur is None or cur.status != "pending" or self._expire_ask_if_overdue_unlocked(cur, t_now):
                        self._set_out_meta(
                            out_meta,
                            is_private_gate=priv_ask,
                            gate_kind="ask",
                            gate_req_id=item.req_id,
                        )
                        return True, "ℹ️ 该提问已超时或已结束。"
                    unrev = bool(cur.privacy_mode) and (not self._is_ask_revealed_for_user_unlocked(cur, clean_uid))
                    cur_pub_rev = bool(cur.public_revealed)
                    cur_priv = bool(cur.privacy_mode)
                if unrev:
                    self._set_out_meta(
                        out_meta,
                        is_private_gate=priv_ask,
                        reveal_req_id="",
                        gate_kind="ask",
                        gate_req_id=item.req_id,
                    )
                    return (
                        True,
                        f"🔒 该隐私提问（`{item.req_id}`）尚未展开。\n"
                        f"👉 请先点击卡片「查看提问内容」，或回复 `查看 {item.req_id}` 展开后再作答（回复「取消提问」可放弃）。",
                    )
                if in_group_surface and cur_priv and (not cur_pub_rev):
                    if not clean_uid:
                        return True, "⚠️ 无法识别你的账号，无法将私密提问发送至私聊。"
                    reveal_txt = self.format_ask_reveal_text(item, commit=False)
                    self._set_out_meta(
                        out_meta,
                        is_private_gate=priv_ask,
                        reveal_req_id=item.req_id,
                        gate_kind="ask",
                        gate_req_id=item.req_id,
                    )
                    if isinstance(out_meta, dict):
                        out_meta["reveal_delivery"] = "dm"
                        out_meta["reveal_dm_userid"] = clean_uid
                        out_meta["reveal_text"] = reveal_txt
                    return True, "🔒 正在将提问内容发送至你的私聊..."
                self._set_out_meta(
                    out_meta,
                    is_private_gate=priv_ask,
                    reveal_req_id="" if commit_reveal else item.req_id,
                    gate_kind="ask",
                    gate_req_id=item.req_id,
                )
                return True, self.format_ask_reveal_text(item, commit=commit_reveal)
            return False, ""

        # Never swallow explicit slash commands, read-only status/navigation queries, or mobile DND commands (unless explicitly targeted by req_id)
        can_bypass = (not explicit_target) if allow_system_bypass is None else bool(allow_system_bypass)
        if can_bypass and _is_system_bypass_command(norm):
            return False, ""

        if low in _ASK_REVEAL_WORDS:
            t_now = time.time()
            with self._lock:
                cur = self._asks.get(item.req_id)
                if cur is None or cur.status != "pending" or self._expire_ask_if_overdue_unlocked(cur, t_now):
                    self._set_out_meta(
                        out_meta,
                        is_private_gate=priv_ask,
                        reveal_req_id="",
                        gate_kind="ask",
                        gate_req_id=item.req_id,
                    )
                    return True, "ℹ️ 该提问已超时或已结束。"
                if in_group_surface and bool(cur.privacy_mode):
                    if not clean_uid:
                        self._set_out_meta(
                            out_meta,
                            is_private_gate=priv_ask,
                            reveal_req_id="",
                            gate_kind="ask",
                            gate_req_id=item.req_id,
                        )
                        return True, "⚠️ 无法识别你的账号，无法将私密提问发送至私聊。"
                    reveal_txt = self.format_ask_reveal_text(cur, commit=False)
                    self._set_out_meta(
                        out_meta,
                        is_private_gate=priv_ask,
                        reveal_req_id=item.req_id,
                        gate_kind="ask",
                        gate_req_id=item.req_id,
                    )
                    if isinstance(out_meta, dict):
                        out_meta["reveal_delivery"] = "dm"
                        out_meta["reveal_dm_userid"] = clean_uid
                        out_meta["reveal_text"] = reveal_txt
                    return True, "🔒 正在将提问内容发送至你的私聊..."
                reveal_txt = self.format_ask_reveal_text(cur, commit=False)
                if commit_reveal:
                    if in_dm_for_group_ask:
                        self.mark_ask_revealed(cur.req_id, userid=clean_uid, target="dm")
                    else:
                        cur.revealed = True
            self._set_out_meta(
                out_meta,
                is_private_gate=priv_ask,
                reveal_req_id="" if commit_reveal else item.req_id,
                gate_kind="ask",
                gate_req_id=item.req_id,
            )
            return True, reveal_txt

        if low in _ASK_CANCEL_WORDS:
            t_now = time.time()
            self._set_out_meta(
                out_meta,
                is_private_gate=priv_ask,
                reveal_req_id="",
                gate_kind="ask",
                gate_req_id=item.req_id,
            )
            with self._lock:
                cur = self._asks.get(item.req_id)
                if cur is None or cur.status != "pending" or self._expire_ask_if_overdue_unlocked(cur, t_now):
                    return True, "ℹ️ 该提问已超时或已结束。"
                cur.status = "cancelled"
                cur.responder_userid = clean_uid
                cur.reply_mode = "voice" if is_voice else "text"
                cur.resolved_at = t_now
                is_sync_handoff = cur.source_kind == "ask_question_sync"
                cur.event.set()
            if is_sync_handoff:
                return True, "🖥️ 已转回电脑端，请在 Antigravity 桌面端继续选择。"
            return True, "🚫 已取消本次提问，并已通知等待中的 Agent。"

        # Privacy guard: unrevealed private asks MUST NOT accept direct answers or echo options/question text
        t_now = time.time()
        with self._lock:
            cur_chk = self._asks.get(item.req_id)
            if cur_chk is None or cur_chk.status != "pending" or self._expire_ask_if_overdue_unlocked(cur_chk, t_now):
                self._set_out_meta(
                    out_meta,
                    is_private_gate=priv_ask,
                    reveal_req_id="",
                    gate_kind="ask",
                    gate_req_id=item.req_id,
                )
                return True, "ℹ️ 该提问已超时或已结束。"
            unrevealed_private = bool(cur_chk.privacy_mode) and (
                not self._is_ask_revealed_for_user_unlocked(cur_chk, clean_uid)
            )
        if unrevealed_private:
            self._set_out_meta(
                out_meta,
                is_private_gate=priv_ask,
                reveal_req_id="",
                gate_kind="ask",
                gate_req_id=item.req_id,
            )
            return (
                True,
                f"🔒 该隐私提问（`{item.req_id}`）尚未展开，暂不直接提交回答或显示选项。\n"
                f"👉 请先点击卡片「查看提问内容」，或回复 `查看 {item.req_id}` 展开后再作答（回复「取消提问」可放弃）。",
            )

        self._set_out_meta(
            out_meta,
            is_private_gate=priv_ask,
            reveal_req_id="",
            gate_kind="ask",
            gate_req_id=item.req_id,
        )

        ex_multi = format_multi_select_example(len(item.options))
        if item.options:
            valid_multi, bad_multi = parse_multi_option_reply(norm, len(item.options))
            if bad_multi:
                return (
                    True,
                    f"⚠️ 选项编号超出范围（有效编号：1~{len(item.options)}），请重新选择，例如回复「{ex_multi}」。",
                )
            if item.multi_select and valid_multi:
                chosen_multi = [item.options[i - 1] for i in valid_multi]
                t_ans = time.time()
                with self._lock:
                    cur = self._asks.get(item.req_id)
                    if cur is None or cur.status != "pending" or self._expire_ask_if_overdue_unlocked(cur, t_ans):
                        return True, "ℹ️ 该提问已超时或已结束。"
                    cur.status = "answered"
                    cur.selected_indices = list(valid_multi)
                    cur.selected_index = valid_multi[0]
                    cur.answer = chosen_multi[0] if len(chosen_multi) == 1 else "；".join(chosen_multi)
                    cur.reply_mode = "voice_multi_option" if is_voice else "text_multi_option"
                    cur.responder_userid = clean_uid
                    cur.resolved_at = t_ans
                    cur.event.set()
                if priv_ask:
                    return (
                        True,
                        f"✅ 已收到你的隐私提问多选回复（`{item.req_id}`），已安全回传给电脑端 Agent（隐私模式已隐藏选项内容）。",
                    )
                chosen_lines = "\n".join(f"{i}. {item.options[i - 1]}" for i in valid_multi)
                return True, f"✅ 已将你的多选结果转交给正在等待的 Agent：\n{chosen_lines}"

        matched_idx: int | None = None
        matched_opt: str = ""
        out_of_range_single: int | None = None
        if item.options:
            m_pick = _OPTION_PICK_RE.match(norm)
            if m_pick:
                idx = int(m_pick.group(1))
                if 1 <= idx <= len(item.options):
                    matched_idx = idx
                    matched_opt = item.options[idx - 1]
                else:
                    out_of_range_single = idx
            if matched_idx is None:
                for idx, opt in enumerate(item.options, 1):
                    if norm.lower() == opt.strip().lower():
                        matched_idx = idx
                        matched_opt = opt
                        out_of_range_single = None
                        break
            if matched_idx is None and out_of_range_single is not None:
                return (
                    True,
                    f"⚠️ 选项编号 {out_of_range_single} 超出范围（有效编号：1~{len(item.options)}），请重新选择。",
                )

        if matched_idx is not None:
            t_ans = time.time()
            with self._lock:
                cur = self._asks.get(item.req_id)
                if cur is None or cur.status != "pending" or self._expire_ask_if_overdue_unlocked(cur, t_ans):
                    return True, "ℹ️ 该提问已超时或已结束。"
                cur.status = "answered"
                cur.answer = matched_opt
                cur.selected_index = matched_idx
                cur.selected_indices = [matched_idx]
                cur.reply_mode = "voice" if is_voice else "text_option"
                cur.responder_userid = clean_uid
                cur.resolved_at = t_ans
                cur.event.set()
            if priv_ask:
                return (
                    True,
                    f"✅ 已收到你的隐私提问回复（`{item.req_id}`），已安全回传给电脑端 Agent（隐私模式已隐藏选项内容）。",
                )
            return True, f"✅ 已将你的选择转交给正在等待的 Agent：\n{matched_idx}. {matched_opt}"

        if not item.allow_free_text:
            if priv_ask:
                if item.multi_select:
                    return (
                        True,
                        f"⚠️ 该隐私提问（`{item.req_id}`）仅支持从选项 1~{len(item.options)} 中多选"
                        f"（请点击卡片提交或回复如 `{ex_multi}`，回复 `查看 {item.req_id}` 可重新查看选项，回复「取消提问」放弃）。",
                    )
                return (
                    True,
                    f"⚠️ 该隐私提问（`{item.req_id}`）仅支持从选项 1~{len(item.options)} 中选择"
                    f"（请点击卡片按钮或回复序号 1~{len(item.options)}，回复 `查看 {item.req_id}` 可重新查看选项，回复「取消提问」放弃）。",
                )
            opts_hint = "\n".join(f"{i}. {o}" for i, o in enumerate(item.options, 1))
            if item.multi_select:
                return (
                    True,
                    f"⚠️ 该提问仅支持从以下选项中多选（点击卡片提交或回复如 `{ex_multi}`，回复「取消提问」放弃）：\n{opts_hint}",
                )
            return (
                True,
                f"⚠️ 该提问仅支持从以下选项中选择（点击卡片按钮或回复序号 1~{len(item.options)}，回复「取消提问」放弃）：\n{opts_hint}",
            )

        t_ans = time.time()
        with self._lock:
            cur = self._asks.get(item.req_id)
            if cur is None or cur.status != "pending" or self._expire_ask_if_overdue_unlocked(cur, t_ans):
                return True, "ℹ️ 该提问已超时或已结束。"
            cur.status = "answered"
            cur.answer = raw_eff
            cur.selected_index = None
            cur.selected_indices = []
            cur.reply_mode = "voice" if is_voice else "text"
            cur.responder_userid = clean_uid
            cur.resolved_at = t_ans
            cur.event.set()
        if priv_ask:
            return (
                True,
                f"✅ 已收到你的隐私提问回复（`{item.req_id}`），已安全回传给电脑端 Agent（隐私模式已隐藏回复内容）。",
            )
        preview = _norm_ws_preview(effective_text, 160)
        return True, f"✅ 已将你的回复转交给正在等待的 Agent：\n> {preview}"

    def try_resolve_ask_from_text(
        self,
        chatid: str,
        text: str,
        *,
        responder_userid: str = "",
        is_voice: bool = False,
        quoted_prefix: str = "",
        quoted_req_id: str = "",
        quoted_text: str = "",
        bot_id: str = "",
        commit_reveal: bool = True,
        chat_type: str = "",
        out_meta: dict[str, Any] | None = None,
    ) -> tuple[bool, str]:
        self._init_out_meta(out_meta)
        asks = self._pending_asks_for_chat(chatid, bot_id=bot_id)
        raw = str(text or "").strip()
        if not raw:
            return False, ""
        user_raw = _strip_prepended_quoted_prefix(raw, quoted_prefix)

        # 1. Explicit inline `#ask_xxx` / `#apv_xxx` takes precedence over quoted targets
        inline_req_id, inline_req_body = _parse_inline_gate_req(user_raw)
        if inline_req_id:
            if not inline_req_id.startswith("ask_"):
                return False, ""
            matched_r = [it for it in asks if it.req_id.lower() == inline_req_id]
            if not matched_r:
                dm_ask = self._find_dm_revealed_group_ask(inline_req_id, chatid, responder_userid, bot_id=bot_id)
                if dm_ask is not None:
                    matched_r = [dm_ask]
            if not matched_r:
                if not asks:
                    return False, ""
                self._set_out_meta(
                    out_meta,
                    is_private_gate=bool(load_config().get("privacy_mode", False)),
                    gate_kind="ask",
                    gate_req_id=inline_req_id,
                )
                return True, f"ℹ️ 提问 `{inline_req_id}` 已超时或已结束，未影响其他待处理任务。"
            return self._resolve_ask_item_from_text(
                matched_r[0],
                inline_req_body,
                responder_userid=responder_userid,
                is_voice=is_voice,
                explicit_target=True,
                commit_reveal=commit_reveal,
                chatid=chatid,
                chat_type=chat_type,
                out_meta=out_meta,
            )

        if not asks:
            target_req_dm = str(quoted_req_id or "").strip().lower()
            if target_req_dm.startswith("ask_"):
                dm_ask_q = self._find_dm_revealed_group_ask(target_req_dm, chatid, responder_userid, bot_id=bot_id)
                if dm_ask_q is not None:
                    return self._resolve_ask_item_from_text(
                        dm_ask_q,
                        user_raw,
                        responder_userid=responder_userid,
                        is_voice=is_voice,
                        explicit_target=True,
                        commit_reveal=commit_reveal,
                        chatid=chatid,
                        chat_type=chat_type,
                        out_meta=out_meta,
                    )
            return False, ""

        # 2. Explicit inline `#conv_short_id` takes precedence over quoted targets
        inline_conv_pref = ""
        inline_conv_body = ""
        m_inline_hash = re.match(r"^[#＃]([A-Za-z0-9_-]{6,36})\s+(.+)$", user_raw, re.DOTALL)
        if m_inline_hash:
            cand_pref = m_inline_hash.group(1).lower()
            if not cand_pref.startswith(("apv_", "ask_")):
                inline_conv_pref = cand_pref
                inline_conv_body = m_inline_hash.group(2).strip()
        if inline_conv_pref:
            if _is_system_bypass_command(inline_conv_body):
                return False, ""
            matched_c = [it for it in asks if it.conv_id and it.conv_id.lower().startswith(inline_conv_pref)]
            if not matched_c:
                return False, ""
            if len(matched_c) > 1:
                self._set_out_meta(
                    out_meta,
                    is_private_gate=bool(load_config().get("privacy_mode", False))
                    or any(bool(it.privacy_mode) for it in matched_c),
                    gate_kind="",
                )
                return True, self._format_disambiguation_prompt([], matched_c)
            return self._resolve_ask_item_from_text(
                matched_c[0],
                inline_conv_body,
                responder_userid=responder_userid,
                is_voice=is_voice,
                explicit_target=True,
                allow_system_bypass=True,
                commit_reveal=commit_reveal,
                chatid=chatid,
                chat_type=chat_type,
                out_meta=out_meta,
            )

        # 3. Multi-ID quote refusal
        quoted_gate_reqs = _extract_distinct_gate_req_ids(quoted_text)
        if len(quoted_gate_reqs) >= 2:
            if _is_system_bypass_command(user_raw):
                return False, ""
            apvs = self._pending_approvals_for_chat(chatid, bot_id=bot_id)
            self._set_out_meta(
                out_meta,
                is_private_gate=bool(load_config().get("privacy_mode", False))
                or any(bool(it.privacy_mode) for it in apvs)
                or any(bool(it.privacy_mode) for it in asks),
                gate_kind="",
            )
            refusal = (
                "⚠️ 引用消息包含多个待确认请求，不能自动选择其中一项（请勿直接引用汇总消息，未执行任何状态变更）。\n"
                + self._format_disambiguation_prompt(apvs, asks)
            )
            return True, refusal

        # 4. Quoted single req_id fallback
        target_req = str(quoted_req_id or "").strip().lower()
        if target_req:
            if not target_req.startswith("ask_"):
                return False, ""
            matched_r = [it for it in asks if it.req_id.lower() == target_req]
            if not matched_r:
                dm_ask_q = self._find_dm_revealed_group_ask(target_req, chatid, responder_userid, bot_id=bot_id)
                if dm_ask_q is not None:
                    matched_r = [dm_ask_q]
            if not matched_r:
                self._set_out_meta(
                    out_meta,
                    is_private_gate=bool(load_config().get("privacy_mode", False)),
                    gate_kind="ask",
                    gate_req_id=target_req,
                )
                return True, f"ℹ️ 提问 `{target_req}` 已超时或已结束，未影响其他待处理任务。"
            return self._resolve_ask_item_from_text(
                matched_r[0],
                user_raw,
                responder_userid=responder_userid,
                is_voice=is_voice,
                explicit_target=True,
                commit_reveal=commit_reveal,
                chatid=chatid,
                chat_type=chat_type,
                out_meta=out_meta,
            )

        # 5. Quoted conversation prefix fallback
        conv_pref = str(quoted_prefix or "").strip().lstrip("#＃").lower()
        if conv_pref:
            if _is_system_bypass_command(user_raw):
                return False, ""
            matched_c = [it for it in asks if it.conv_id and it.conv_id.lower().startswith(conv_pref)]
            if not matched_c:
                return False, ""
            if len(matched_c) > 1:
                self._set_out_meta(
                    out_meta,
                    is_private_gate=bool(load_config().get("privacy_mode", False))
                    or any(bool(it.privacy_mode) for it in matched_c),
                    gate_kind="",
                )
                return True, self._format_disambiguation_prompt([], matched_c)
            return self._resolve_ask_item_from_text(
                matched_c[0],
                user_raw,
                responder_userid=responder_userid,
                is_voice=is_voice,
                explicit_target=True,
                allow_system_bypass=True,
                commit_reveal=commit_reveal,
                chatid=chatid,
                chat_type=chat_type,
                out_meta=out_meta,
            )

        if len(asks) > 1:
            is_group_chat = (str(chat_type or "").strip().lower() == "group") or all(bool(it.is_group) for it in asks)
            if is_group_chat:
                return False, ""
            apvs = self._pending_approvals_for_chat(chatid, bot_id=bot_id)
            self._set_out_meta(
                out_meta,
                is_private_gate=bool(load_config().get("privacy_mode", False))
                or any(bool(it.privacy_mode) for it in apvs)
                or any(bool(it.privacy_mode) for it in asks),
                gate_kind="",
            )
            return True, self._format_disambiguation_prompt(apvs, asks)
        return self._resolve_ask_item_from_text(
            asks[0],
            user_raw,
            responder_userid=responder_userid,
            is_voice=is_voice,
            explicit_target=False,
            commit_reveal=commit_reveal,
            chatid=chatid,
            chat_type=chat_type,
            out_meta=out_meta,
        )

    def _format_disambiguation_prompt(
        self,
        approvals: list[PendingApproval],
        asks: list[PendingAsk],
    ) -> str:
        priv_global = bool(load_config().get("privacy_mode", False))
        lines = ["🛡️ 当前有多个待处理请求并存，为防止误批或答错对象，未执行任何状态变更："]
        for it in approvals:
            priv = priv_global or bool(it.privacy_mode)
            cat = str((it.risk or {}).get("category") or "高危操作")
            sid_s = f" (#{it.conv_id[:8]})" if it.conv_id else ""
            if priv:
                desc = f"{cat}（隐私模式已隐藏详情）"
            else:
                ws = f"📁{it.workspace_name} · " if it.workspace_name else ""
                sm = _norm_ws_preview(str((it.risk or {}).get("summary") or ""), 40)
                desc = f"{ws}{cat}：{sm}" if sm else f"{ws}{cat}"
            lines.append(f"• [高危审批] `{it.req_id}`{sid_s} — {desc}")
        for it in asks:
            priv = priv_global or bool(it.privacy_mode)
            sid_s = f" (#{it.conv_id[:8]})" if it.conv_id else ""
            if priv:
                desc = "隐私保护提问（回复 `查看 " + it.req_id + "` 查看详情）"
            else:
                ws = f"📁{it.workspace_name} · " if it.workspace_name else ""
                q_prev = _norm_ws_preview(it.question or it.title, 40)
                desc = f"{ws}{q_prev}"
            lines.append(f"• [主动提问] `{it.req_id}`{sid_s} — {desc}")
        lines.append("\n👉 请点击对应卡片按钮，或直接复制带编号的指令回复（请勿直接引用本汇总消息）：")
        if approvals:
            lines.append(f"  - 审批：`#{approvals[0].req_id} 放行本次` / `#{approvals[0].req_id} 拒绝执行`")
        if asks:
            lines.append(f"  - 提问：`#{asks[0].req_id} 你的回答`")
        return "\n".join(lines)

    @staticmethod
    def _quote_text_matches_ask(quoted_text: str, ask: PendingAsk) -> bool:
        qt = str(quoted_text or "").strip()
        if not qt:
            return False
        if ask.req_id and ask.req_id.lower() in qt.lower():
            return True
        if ask.title and ask.title in qt:
            return True
        q_head = (ask.question or "").strip()[:16]
        if len(q_head) >= 4 and q_head in qt:
            return True
        return False

    @staticmethod
    def _format_pretool_runtime_status(
        cfg: dict[str, Any],
        hook_status: dict[str, Any] | None,
        *,
        rc_enabled: bool = True,
    ) -> tuple[bool, list[str]]:
        """Inspect pretool approval switch, remote control flag, and PreToolUse Hook readiness."""
        cur_cfg = cfg if isinstance(cfg, dict) else {}
        hs = hook_status if isinstance(hook_status, dict) else {}
        pretool_on = bool(cur_cfg.get("pretool_approval_enabled", False))
        rc_on = bool(rc_enabled) and bool(cur_cfg.get("remote_control_enabled", True))

        hooks_map = hs.get("hooks") if isinstance(hs.get("hooks"), dict) else {}
        pt_info = hooks_map.get("PreToolUse") if isinstance(hooks_map.get("PreToolUse"), dict) else None
        hook_installed = bool(hs.get("installed", False))
        hook_raw_enabled = bool(hs.get("raw_enabled", hs.get("enabled", False)))

        if pt_info is not None:
            has_pretool = bool(pt_info.get("present", False))
            cmd_ok = bool(pt_info.get("command_matches", False))
            matcher_ok = bool(pt_info.get("matcher_matches", False))
            timeout_ok = bool(pt_info.get("timeout_ok", False))
        else:
            has_pretool = bool(hs.get("has_pretool", False))
            cmd_ok = bool(hs.get("command_matches", True))
            matcher_ok = has_pretool
            timeout_ok = has_pretool

        hook_ok = bool(hook_installed and hook_raw_enabled and has_pretool and cmd_ok and matcher_ok and timeout_ok)

        if not hook_installed:
            hook_desc = "未安装全局 Hook"
        elif not hook_raw_enabled:
            hook_desc = "已安装但当前处于禁用状态"
        elif not has_pretool:
            hook_desc = "未安装 PreToolUse 规则"
        elif not (cmd_ok and matcher_ok and timeout_ok):
            issues: list[str] = []
            if not cmd_ok:
                issues.append("命令路径不一致")
            if not matcher_ok:
                issues.append("matcher 规则不一致")
            if not timeout_ok:
                issues.append("超时时间不足")
            hook_desc = f"已安装但需同步（{'、'.join(issues)}）"
        else:
            hook_desc = "已安装且已生效（命令/规则/超时正常）"

        is_active = bool(pretool_on and rc_on and hook_ok)
        lines = [
            f"• 高危远程审批开关：{'已开启' if pretool_on else '未开启'}",
            f"• 远程控制状态：{'已开启' if rc_on else '已暂停'}",
            f"• PreToolUse Hook：{hook_desc}",
        ]
        if not is_active:
            reasons: list[str] = []
            if not pretool_on:
                reasons.append("高危远程审批开关未开启")
            if not rc_on:
                reasons.append("远程控制已暂停")
            if not hook_ok:
                reasons.append(f"PreToolUse Hook {hook_desc}")
            lines.append(
                f"⚠️ 注意：当前高危操作不会触发远程审批（{'；'.join(reasons)}），请在电脑端开启并同步 Hook 后生效。"
            )
        return is_active, lines

    @staticmethod
    def _format_exemption_records_brief(recs: list[dict[str, Any]], *, show_bot: bool = True) -> str:
        """Format privacy-safe exemption summaries (`#<cid[:8]>`, bot tag, remaining minutes)."""
        parts: list[str] = []
        for rec in recs[:6]:
            sid8 = str(rec.get("conv_id") or "")[:8]
            rb = str(rec.get("bot_id") or "").strip()
            rem_min = max(1, (int(rec.get("remaining_sec") or 0) + 59) // 60)
            bot_tag = f"[{rb or '主机器人'}]" if show_bot else ""
            parts.append(f"#{sid8}{bot_tag}(剩{rem_min}分)")
        if len(recs) > 6:
            parts.append(f"等共{len(recs)}个")
        return "、".join(parts)

    def try_handle_inbound_text(
        self,
        chatid: str,
        text: str,
        *,
        responder_userid: str = "",
        is_voice: bool = False,
        quoted_prefix: str = "",
        quoted_req_id: str = "",
        quoted_text: str = "",
        unresolved_quote: bool = False,
        rc_enabled: bool = True,
        bot_id: str = "",
        commit_reveal: bool = True,
        chat_type: str = "",
        out_meta: dict[str, Any] | None = None,
    ) -> tuple[bool, str]:
        """Unified inbound text/voice hook for WeComBotManager before AgyController dispatch."""
        self._init_out_meta(out_meta)
        raw = str(text or "").strip()
        # Do NOT strip `?`/`？` before matching global control commands (e.g. "恢复审批？")
        norm = raw.strip("。.!！,，、 ")
        cur_bot = str(bot_id or "").strip()

        # 1) Revoke ALL exemptions across all bots
        if norm in ("恢复审批 全部", "恢复全部审批", "取消全部免审", "重置全部免审", "恢复审批全部") or re.match(
            r"^(?:恢复审批|取消免审|重置免审)\s+(?:全部|所有|all)$",
            norm,
            re.IGNORECASE,
        ):
            cleared = self.revoke_session_exempt(all_bots=True)
            cfg_now = load_config()
            try:
                hook_st = get_global_hook_status()
            except Exception:
                hook_st = {}
            is_active, status_lines = self._format_pretool_runtime_status(
                cfg_now,
                hook_st,
                rc_enabled=rc_enabled,
            )
            self._set_out_meta(
                out_meta,
                is_private_gate=bool(cfg_now.get("privacy_mode", False)),
                gate_kind="",
            )
            if cleared > 0:
                if is_active:
                    head = f"✅ 已清除全部机器人下共 {cleared} 个会话的免审授权，所有会话后续高危操作将触发远程审批。"
                else:
                    head = f"✅ 已清除全部机器人下共 {cleared} 个会话的免审授权。"
            else:
                if is_active:
                    head = "ℹ️ 当前全部机器人下均没有处于免审状态的会话，所有会话高危操作将触发远程审批。"
                else:
                    head = "ℹ️ 当前全部机器人下均没有处于免审状态的会话。"
            return True, "\n".join([head, *status_lines])

        # 2) Revoke exemption by explicit session prefix across all bots (`恢复审批 #abc123` / `取消免审 #abc123`)
        m_rev_pref = re.match(r"^(?:恢复审批|取消免审|重置免审)\s+[#＃]?([A-Za-z0-9_-]{4,64})$", norm)
        if m_rev_pref:
            pref = m_rev_pref.group(1)
            cleared = self.revoke_session_exempt(conv_prefix=pref)
            remaining_all = self.list_session_exemption_records()
            cfg_now = load_config()
            try:
                hook_st = get_global_hook_status()
            except Exception:
                hook_st = {}
            is_active, status_lines = self._format_pretool_runtime_status(
                cfg_now,
                hook_st,
                rc_enabled=rc_enabled,
            )
            self._set_out_meta(
                out_meta,
                is_private_gate=bool(cfg_now.get("privacy_mode", False)),
                gate_kind="",
            )
            rem_desc = self._format_exemption_records_brief(remaining_all, show_bot=True) if remaining_all else ""
            if cleared > 0:
                if not remaining_all:
                    head = (
                        f"✅ 已清除匹配 `#{pref}` 的 {cleared} 个会话免审授权，当前已无免审会话，后续高危操作将触发远程审批。"
                        if is_active
                        else f"✅ 已清除匹配 `#{pref}` 的 {cleared} 个会话免审授权。"
                    )
                else:
                    head = (
                        f"✅ 已清除匹配 `#{pref}` 的 {cleared} 个会话免审授权。\n"
                        f"⚠️ 当前仍有 {len(remaining_all)} 个其他会话处于免审状态（{rem_desc}），这些会话仍可能自动放行。"
                        f"如需全部恢复请回复「恢复审批 全部」。"
                    )
            else:
                if not remaining_all:
                    head = (
                        f"ℹ️ 未找到匹配 `#{pref}` 的免审会话，当前没有处于免审状态的会话，高危操作将触发远程审批。"
                        if is_active
                        else f"ℹ️ 未找到匹配 `#{pref}` 的免审会话，当前没有处于免审状态的会话。"
                    )
                else:
                    head = (
                        f"⚠️ 未找到匹配 `#{pref}` 的免审会话，当前仍有 {len(remaining_all)} 个会话处于免审状态（{rem_desc}），"
                        f"这些会话仍可能自动放行。\n如需撤销请回复「恢复审批 全部」或指定「恢复审批 #<会话前8位>」。"
                    )
            return True, "\n".join([head, *status_lines])

        # 3) Revoke current bot's exemptions only — with honest reporting of any exemptions still active on other bots
        if norm in ("恢复审批", "取消免审", "重置免审"):
            cleared = self.revoke_session_exempt(bot_id=cur_bot)
            remaining_other = self.list_session_exemption_records(exclude_bot_id=cur_bot)
            cfg_now = load_config()
            try:
                hook_st = get_global_hook_status()
            except Exception:
                hook_st = {}
            is_active, status_lines = self._format_pretool_runtime_status(
                cfg_now,
                hook_st,
                rc_enabled=rc_enabled,
            )
            self._set_out_meta(
                out_meta,
                is_private_gate=bool(cfg_now.get("privacy_mode", False)),
                gate_kind="",
            )
            if cleared > 0 and not remaining_other:
                if is_active:
                    head = f"✅ 已清除 {cleared} 个会话的免审授权，后续高危操作将触发远程审批。"
                else:
                    head = f"✅ 已清除 {cleared} 个会话的免审授权。"
            elif cleared > 0 and remaining_other:
                first_sid = str(remaining_other[0].get("conv_id") or "")[:8]
                other_desc = self._format_exemption_records_brief(remaining_other, show_bot=True)
                if is_active:
                    head = (
                        f"✅ 已清除 {cleared} 个会话的免审授权，当前机器人下后续高危操作将触发远程审批。\n"
                        f"⚠️ 注意：其他机器人仍有 {len(remaining_other)} 个会话处于免审状态（{other_desc}），"
                        f"这些会话仍可能自动放行。如需全部恢复请回复「恢复审批 全部」或「恢复审批 #{first_sid}」。"
                    )
                else:
                    head = (
                        f"✅ 已清除 {cleared} 个会话的免审授权。\n"
                        f"⚠️ 注意：其他机器人仍有 {len(remaining_other)} 个会话处于免审状态（{other_desc}），"
                        f"这些会话仍可能自动放行。如需全部恢复请回复「恢复审批 全部」或「恢复审批 #{first_sid}」。"
                    )
            elif cleared == 0 and not remaining_other:
                if is_active:
                    head = "ℹ️ 当前没有处于免审状态的会话，高危操作将触发远程审批。"
                else:
                    head = "ℹ️ 当前没有处于免审状态的会话。"
            else:
                # cleared == 0 and remaining_other: NEVER claim "高危操作将触发远程审批"!
                other_desc = self._format_exemption_records_brief(remaining_other, show_bot=True)
                head = (
                    f"⚠️ 当前机器人下没有免审会话，但其他机器人仍有 {len(remaining_other)} 个会话处于免审状态（{other_desc}），"
                    f"这些会话仍可能自动放行。\n如需撤销请回复「恢复审批 全部」或「恢复审批 #<会话前8位>」。"
                )
            return True, "\n".join([head, *status_lines])

        if norm in ("免审状态", "审批状态"):
            apvs_scoped = self._pending_approvals_for_chat(chatid, bot_id=bot_id)
            asks_scoped = self._pending_asks_for_chat(chatid, bot_id=bot_id)
            cur_exempt_recs = self.list_session_exemption_records(bot_id=cur_bot)
            other_exempt_recs = self.list_session_exemption_records(exclude_bot_id=cur_bot)
            cfg_now = load_config()
            priv_now = bool(cfg_now.get("privacy_mode", False))
            try:
                hook_st = get_global_hook_status()
            except Exception:
                hook_st = {}
            _is_active, status_lines = self._format_pretool_runtime_status(
                cfg_now,
                hook_st,
                rc_enabled=rc_enabled,
            )
            self._set_out_meta(
                out_meta,
                is_private_gate=priv_now
                or any(bool(it.privacy_mode) for it in apvs_scoped)
                or any(bool(it.privacy_mode) for it in asks_scoped),
                gate_kind="",
            )
            lines = [
                "🛡️ 当前远程审批与主动提问状态：",
                f"• 待审批高危操作：{len(apvs_scoped)} 项",
                f"• 待回答主动提问：{len(asks_scoped)} 项",
                f"• 本会话免审数量：{len(cur_exempt_recs)} 个",
            ]
            if cur_exempt_recs:
                cur_desc = self._format_exemption_records_brief(cur_exempt_recs, show_bot=False)
                lines.append(f"• 当前机器人免审会话：{cur_desc}（发「恢复审批」可收回当前机器人免审）")
            if other_exempt_recs:
                other_desc = self._format_exemption_records_brief(other_exempt_recs, show_bot=True)
                lines.append(
                    f"• 其他机器人免审会话（{len(other_exempt_recs)} 个）：{other_desc}"
                    f"（发「恢复审批 全部」或「恢复审批 #<会话前8位>」可收回）"
                )
            lines.extend(status_lines)
            return True, "\n".join(lines)

        apvs = self._pending_approvals_for_chat(chatid, bot_id=bot_id)
        asks = self._pending_asks_for_chat(chatid, bot_id=bot_id)
        total_pending = len(apvs) + len(asks)

        # Remote control paused: NEVER allow approving/changing approval state or answering gates!
        if not rc_enabled:
            target_q_req = str(quoted_req_id or "").strip().lower()
            inline_req_rc, _ = _parse_inline_gate_req(_strip_prepended_quoted_prefix(raw, quoted_prefix))
            if target_q_req or inline_req_rc or total_pending > 0:
                low_n = norm.lower()
                if (
                    target_q_req
                    or inline_req_rc
                    or low_n in _APPROVAL_ALLOW_WORDS
                    or low_n in _APPROVAL_SESSION_WORDS
                    or low_n in _APPROVAL_SESSION_CONFIRM_WORDS
                    or low_n in _APPROVAL_SESSION_CANCEL_WORDS
                    or low_n in _APPROVAL_DENY_WORDS
                    or low_n in _APPROVAL_AMBIGUOUS_ACK_WORDS
                    or re.match(r"^(?:拒绝|拒绝执行|拦截|驳回|deny|reject)\s+", norm, re.IGNORECASE)
                ):
                    self._set_out_meta(
                        out_meta,
                        is_private_gate=bool(load_config().get("privacy_mode", False))
                        or any(bool(it.privacy_mode) for it in apvs)
                        or any(bool(it.privacy_mode) for it in asks),
                        gate_kind="",
                    )
                    return (
                        True,
                        "⏸️ 电脑端已暂停远程控制，无法通过企业微信审批高危操作或开启免审（待处理请求已转回电脑端确认）。",
                    )
            return False, ""

        # Isolate the user's own message body from any caller-prepended quoted_prefix
        user_raw = _strip_prepended_quoted_prefix(raw, quoted_prefix)

        # Priority 1a: Explicit INLINE request ID (`#apv_xxx ...`, `#ask_xxx ...`, `查看 ask_xxx`)
        # Always parsed BEFORE quoted_req_id and BEFORE multi-ID quote refusal so explicit targets win.
        inline_req_id, inline_req_body = _parse_inline_gate_req(user_raw)
        if inline_req_id:
            if inline_req_id.startswith("apv_"):
                matched_a = [it for it in apvs if it.req_id.lower() == inline_req_id]
                if not matched_a:
                    tomb = self.get_approval_tombstone(inline_req_id)
                    self._set_out_meta(
                        out_meta,
                        is_private_gate=bool(load_config().get("privacy_mode", False))
                        or bool((tomb or {}).get("privacy_mode", False)),
                        gate_kind="approval",
                        gate_req_id=inline_req_id,
                    )
                    return True, f"ℹ️ 审批 `{inline_req_id}` 已超时或已处理，未改动其他待处理任务。"
                return self._resolve_approval_item_from_text(
                    matched_a[0],
                    inline_req_body,
                    responder_userid=responder_userid,
                    is_voice=is_voice,
                    explicit_target=True,
                    out_meta=out_meta,
                )
            if inline_req_id.startswith("ask_"):
                matched_k = [it for it in asks if it.req_id.lower() == inline_req_id]
                if not matched_k:
                    dm_ask = self._find_dm_revealed_group_ask(inline_req_id, chatid, responder_userid, bot_id=bot_id)
                    if dm_ask is not None:
                        matched_k = [dm_ask]
                if not matched_k:
                    self._set_out_meta(
                        out_meta,
                        is_private_gate=bool(load_config().get("privacy_mode", False)),
                        gate_kind="ask",
                        gate_req_id=inline_req_id,
                    )
                    return True, f"ℹ️ 提问 `{inline_req_id}` 已超时或已结束，未影响其他待处理任务。"
                return self._resolve_ask_item_from_text(
                    matched_k[0],
                    inline_req_body,
                    responder_userid=responder_userid,
                    is_voice=is_voice,
                    explicit_target=True,
                    commit_reveal=commit_reveal,
                    chatid=chatid,
                    chat_type=chat_type,
                    out_meta=out_meta,
                )

        # Priority 1b: Explicit INLINE conversation short-id prefix (`#conv_short_id ...`)
        # Always parsed BEFORE quoted_req_id and BEFORE multi-ID quote refusal.
        inline_conv_pref = ""
        inline_conv_body = ""
        m_inline_hash = re.match(r"^[#＃]([A-Za-z0-9_-]{6,36})\s+(.+)$", user_raw, re.DOTALL)
        if m_inline_hash:
            cand_pref = m_inline_hash.group(1).lower()
            if not cand_pref.startswith(("apv_", "ask_")):
                inline_conv_pref = cand_pref
                inline_conv_body = m_inline_hash.group(2).strip()
        if inline_conv_pref:
            if _is_system_bypass_command(inline_conv_body):
                return False, ""
            m_apvs = [it for it in apvs if it.conv_id and it.conv_id.lower().startswith(inline_conv_pref)]
            m_asks = [it for it in asks if it.conv_id and it.conv_id.lower().startswith(inline_conv_pref)]
            if not m_apvs and not m_asks:
                return False, ""
            if len(m_apvs) + len(m_asks) > 1:
                self._set_out_meta(
                    out_meta,
                    is_private_gate=bool(load_config().get("privacy_mode", False))
                    or any(bool(it.privacy_mode) for it in m_apvs)
                    or any(bool(it.privacy_mode) for it in m_asks),
                    gate_kind="",
                )
                return True, self._format_disambiguation_prompt(m_apvs, m_asks)
            if m_apvs:
                return self._resolve_approval_item_from_text(
                    m_apvs[0],
                    inline_conv_body,
                    responder_userid=responder_userid,
                    is_voice=is_voice,
                    explicit_target=True,
                    out_meta=out_meta,
                )
            return self._resolve_ask_item_from_text(
                m_asks[0],
                inline_conv_body,
                responder_userid=responder_userid,
                is_voice=is_voice,
                explicit_target=True,
                allow_system_bypass=True,
                commit_reveal=commit_reveal,
                chatid=chatid,
                chat_type=chat_type,
                out_meta=out_meta,
            )

        # Priority 1c: Multi-ID quote refusal (defense-in-depth)!
        # If quoted_text mentions >= 2 distinct gate request IDs and user gave NO inline target,
        # REFUSE immediately without modifying any pending item — even if only 1 pending item remains!
        quoted_gate_reqs = _extract_distinct_gate_req_ids(quoted_text)
        if len(quoted_gate_reqs) >= 2:
            if _is_system_bypass_command(user_raw):
                return False, ""
            self._set_out_meta(
                out_meta,
                is_private_gate=bool(load_config().get("privacy_mode", False))
                or any(bool(it.privacy_mode) for it in apvs)
                or any(bool(it.privacy_mode) for it in asks),
                gate_kind="",
            )
            if total_pending == 0:
                return (
                    True,
                    "⚠️ 引用消息包含多个待确认请求，不能自动选择其中一项（请勿直接引用汇总消息）。\nℹ️ 当前已无待处理的审批或提问请求，未执行任何操作。",
                )
            refusal = (
                "⚠️ 引用消息包含多个待确认请求，不能自动选择其中一项（请勿直接引用汇总消息，未执行任何状态变更）。\n"
                + self._format_disambiguation_prompt(apvs, asks)
            )
            return True, refusal

        # Priority 1d: Quoted single request ID fallback
        q_req_target = str(quoted_req_id or "").strip().lower()
        if q_req_target:
            if q_req_target.startswith("apv_"):
                matched_a = [it for it in apvs if it.req_id.lower() == q_req_target]
                if not matched_a:
                    tomb = self.get_approval_tombstone(q_req_target)
                    self._set_out_meta(
                        out_meta,
                        is_private_gate=bool(load_config().get("privacy_mode", False))
                        or bool((tomb or {}).get("privacy_mode", False)),
                        gate_kind="approval",
                        gate_req_id=q_req_target,
                    )
                    return True, f"ℹ️ 审批 `{q_req_target}` 已超时或已处理，未改动其他待处理任务。"
                return self._resolve_approval_item_from_text(
                    matched_a[0],
                    user_raw,
                    responder_userid=responder_userid,
                    is_voice=is_voice,
                    explicit_target=True,
                    out_meta=out_meta,
                )
            if q_req_target.startswith("ask_"):
                matched_k = [it for it in asks if it.req_id.lower() == q_req_target]
                if not matched_k:
                    dm_ask_q = self._find_dm_revealed_group_ask(q_req_target, chatid, responder_userid, bot_id=bot_id)
                    if dm_ask_q is not None:
                        matched_k = [dm_ask_q]
                if not matched_k:
                    self._set_out_meta(
                        out_meta,
                        is_private_gate=bool(load_config().get("privacy_mode", False)),
                        gate_kind="ask",
                        gate_req_id=q_req_target,
                    )
                    return True, f"ℹ️ 提问 `{q_req_target}` 已超时或已结束，未影响其他待处理任务。"
                return self._resolve_ask_item_from_text(
                    matched_k[0],
                    user_raw,
                    responder_userid=responder_userid,
                    is_voice=is_voice,
                    explicit_target=True,
                    commit_reveal=commit_reveal,
                    chatid=chatid,
                    chat_type=chat_type,
                    out_meta=out_meta,
                )

        if total_pending == 0:
            return False, ""

        # Priority 2: Unresolved quote MUST NEVER approve/modify high-risk operations or guess across multiple requests!
        if unresolved_quote:
            if len(apvs) == 0 and len(asks) == 1 and self._quote_text_matches_ask(quoted_text, asks[0]):
                return self._resolve_ask_item_from_text(
                    asks[0],
                    user_raw,
                    responder_userid=responder_userid,
                    is_voice=is_voice,
                    explicit_target=True,
                    allow_system_bypass=True,
                    commit_reveal=commit_reveal,
                    chatid=chatid,
                    chat_type=chat_type,
                    out_meta=out_meta,
                )
            return False, ""

        # Priority 3: Quoted conversation short-id prefix fallback
        q_conv_pref = str(quoted_prefix or "").strip().lstrip("#＃").lower()
        if q_conv_pref:
            if _is_system_bypass_command(user_raw):
                return False, ""
            m_apvs = [it for it in apvs if it.conv_id and it.conv_id.lower().startswith(q_conv_pref)]
            m_asks = [it for it in asks if it.conv_id and it.conv_id.lower().startswith(q_conv_pref)]
            if not m_apvs and not m_asks:
                return False, ""
            if len(m_apvs) + len(m_asks) > 1:
                self._set_out_meta(
                    out_meta,
                    is_private_gate=bool(load_config().get("privacy_mode", False))
                    or any(bool(it.privacy_mode) for it in m_apvs)
                    or any(bool(it.privacy_mode) for it in m_asks),
                    gate_kind="",
                )
                return True, self._format_disambiguation_prompt(m_apvs, m_asks)
            if m_apvs:
                return self._resolve_approval_item_from_text(
                    m_apvs[0],
                    user_raw,
                    responder_userid=responder_userid,
                    is_voice=is_voice,
                    explicit_target=True,
                    out_meta=out_meta,
                )
            return self._resolve_ask_item_from_text(
                m_asks[0],
                user_raw,
                responder_userid=responder_userid,
                is_voice=is_voice,
                explicit_target=True,
                allow_system_bypass=True,
                commit_reveal=commit_reveal,
                chatid=chatid,
                chat_type=chat_type,
                out_meta=out_meta,
            )

        # Priority 4: Unquoted message — never swallow system navigation, read-only queries, or mobile DND commands
        if _is_system_bypass_command(user_raw):
            return False, ""

        # Multiple concurrent pending requests (e.g. Approval A + Ask B, or two Approvals): NEVER guess!
        if total_pending > 1:
            if (not apvs) and (
                str(chat_type or "").strip().lower() == "group" or all(bool(it.is_group) for it in asks)
            ):
                return False, ""
            self._set_out_meta(
                out_meta,
                is_private_gate=bool(load_config().get("privacy_mode", False))
                or any(bool(it.privacy_mode) for it in apvs)
                or any(bool(it.privacy_mode) for it in asks),
                gate_kind="",
            )
            return True, self._format_disambiguation_prompt(apvs, asks)

        # Exactly 1 pending item in this chat
        if apvs:
            return self._resolve_approval_item_from_text(
                apvs[0],
                user_raw,
                responder_userid=responder_userid,
                is_voice=is_voice,
                explicit_target=False,
                out_meta=out_meta,
            )
        return self._resolve_ask_item_from_text(
            asks[0],
            user_raw,
            responder_userid=responder_userid,
            is_voice=is_voice,
            explicit_target=False,
            commit_reveal=commit_reveal,
            chatid=chatid,
            chat_type=chat_type,
            out_meta=out_meta,
        )

    def has_pending_for_chat(self, chatid: str, bot_id: str = "") -> bool:
        return bool(
            self._pending_approvals_for_chat(chatid, bot_id=bot_id)
            or self._pending_asks_for_chat(chatid, bot_id=bot_id)
        )

    def has_private_pending_for_chat(self, chatid: str, bot_id: str = "") -> bool:
        """Return True if any live (non-expired) pending approval or ask for `(chatid, bot_id)` has `privacy_mode=True`."""
        clean = str(chatid or "").strip()
        bid = str(bot_id or "").strip()
        t_now = time.time()
        with self._lock:
            self._expire_overdue_strict_unlocked(t_now)
            for it in self._approvals.values():
                if (
                    it.status == "pending"
                    and t_now < it.deadline
                    and bool(it.privacy_mode)
                    and (not it.chatid or it.chatid == clean)
                    and (not bid or not it.bot_id or it.bot_id == bid)
                ):
                    return True
            for it in self._asks.values():
                if (
                    it.status == "pending"
                    and t_now < it.deadline
                    and bool(it.privacy_mode)
                    and (not it.chatid or it.chatid == clean)
                    and (not bid or not it.bot_id or it.bot_id == bid)
                ):
                    return True
        return False

    # ------------------------------------------------------------------
    # Shared inspection & shutdown
    # ------------------------------------------------------------------

    def has_active_gate_for_conv(self, conv_id: str) -> bool:
        cid = str(conv_id or "").strip()
        if not cid:
            return False
        t_now = time.time()
        with self._lock:
            self._expire_overdue_strict_unlocked(t_now)
            if any(it.status == "pending" and t_now < it.deadline and it.conv_id == cid for it in self._approvals.values()):
                return True
            if any(it.status == "pending" and t_now < it.deadline and it.conv_id == cid for it in self._asks.values()):
                return True
        return False

    def get_pending_counts(self) -> dict[str, int]:
        t_now = time.time()
        with self._lock:
            self._expire_overdue_strict_unlocked(t_now)
            self._prune_expired_exemptions_unlocked(t_now)
            return {
                "approvals": sum(1 for it in self._approvals.values() if it.status == "pending" and t_now < it.deadline),
                "asks": sum(1 for it in self._asks.values() if it.status == "pending" and t_now < it.deadline),
                "session_exemptions": len(self._session_exempt_convs),
            }

    def list_pending_items(self) -> dict[str, list[dict[str, Any]]]:
        """Return structured snapshots of all currently pending approvals and asks for the unified desktop manager."""
        now = time.time()
        with self._lock:
            self._expire_overdue_strict_unlocked(now)
            approvals_out: list[dict[str, Any]] = []
            for it in sorted(
                (x for x in self._approvals.values() if x.status == "pending" and now < x.deadline),
                key=lambda x: x.created_at,
                reverse=True,
            ):
                elapsed = max(0.0, now - it.created_at)
                approvals_out.append(
                    {
                        "kind": "approval",
                        "req_id": it.req_id,
                        "conv_id": it.conv_id,
                        "chatid": it.chatid,
                        "bot_id": it.bot_id,
                        "workspace_name": it.workspace_name,
                        "conv_title": it.conv_title,
                        "category": str((it.risk or {}).get("category") or "高危操作"),
                        "tool_name": str((it.risk or {}).get("tool_name") or ""),
                        "summary": str((it.risk or {}).get("summary") or ""),
                        "privacy_mode": bool(it.privacy_mode),
                        "timeout_sec": it.timeout_sec,
                        "deadline": it.deadline,
                        "elapsed_sec": int(elapsed),
                        "remaining_sec": max(0, int(it.deadline - now)),
                    }
                )
            asks_out: list[dict[str, Any]] = []
            for it in sorted(
                (x for x in self._asks.values() if x.status == "pending" and now < x.deadline),
                key=lambda x: x.created_at,
                reverse=True,
            ):
                elapsed = max(0.0, now - it.created_at)
                asks_out.append(
                    {
                        "kind": "ask",
                        "req_id": it.req_id,
                        "conv_id": it.conv_id,
                        "chatid": it.chatid,
                        "bot_id": it.bot_id,
                        "workspace_name": it.workspace_name,
                        "title": it.title,
                        "question": it.question,
                        "options": list(it.options),
                        "privacy_mode": bool(it.privacy_mode),
                        "multi_select": bool(it.multi_select),
                        "source_kind": str(it.source_kind or "ask"),
                        "timeout_sec": it.timeout_sec,
                        "deadline": it.deadline,
                        "elapsed_sec": int(elapsed),
                        "remaining_sec": max(0, int(it.deadline - now)),
                    }
                )
        return {"approvals": approvals_out, "asks": asks_out}

    def shutdown(self) -> None:
        """Immediately wake all blocked /pretool and /ask threads on app exit and reject late gates."""
        now = time.time()
        with self._lock:
            self._shutting_down = True
            for item in list(self._approvals.values()):
                if item.status == "pending":
                    item.status = "shutdown"
                    item.reason = "推送助手正在退出"
                    item.resolved_at = now
                    self._record_approval_tombstone_unlocked(item, source="shutdown")
                    item.event.set()
            for ask in list(self._asks.values()):
                if ask.status == "pending":
                    ask.status = "shutdown"
                    ask.resolved_at = now
                    ask.event.set()


# ---------------------------------------------------------------------------
# Lightweight RUN_STATE_WAITING_FOR_USER Watcher
# ---------------------------------------------------------------------------


def _parse_iso_epoch(raw: str) -> float | None:
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


class WaitingForUserWatcher:
    """Detect conversations stuck in RUN_STATE_WAITING_FOR_USER and emit deduplicated reminders."""

    def __init__(
        self,
        *,
        has_active_gate_fn: Callable[[str], bool] | None = None,
        boot_stale_sec: float = 300.0,
        on_desktop_resolved: Callable[[str], None] | None = None,
    ) -> None:
        self._has_active_gate = has_active_gate_fn or (lambda _cid: False)
        self._boot_stale_sec = max(30.0, float(boot_stale_sec))
        self._on_desktop_resolved = on_desktop_resolved
        self._lock = threading.Lock()
        self._initialized = False
        self._waiting_since: dict[str, float] = {}
        self._waiting_sig: dict[str, str] = {}
        self._notified_sig: dict[str, str] = {}
        self._retry_counts: dict[tuple[str, str], int] = {}
        self._next_retry_at: dict[tuple[str, str], float] = {}

    def mark_reminder_sent(self, conv_id: str, sig: str) -> None:
        cid = str(conv_id or "").strip()
        s = str(sig or "waiting").strip() or "waiting"
        if not cid:
            return
        with self._lock:
            self._notified_sig[cid] = s
            self._retry_counts.pop((cid, s), None)
            self._next_retry_at.pop((cid, s), None)

    def mark_reminder_unconfirmed(self, conv_id: str, sig: str) -> None:
        """Do NOT auto-retry an unconfirmed reminder to avoid duplicate spam."""
        self.mark_reminder_sent(conv_id, sig)

    def mark_reminder_failed(
        self,
        conv_id: str,
        sig: str,
        *,
        max_retries: int = 3,
        retry_backoff_sec: float = 15.0,
        now: float | None = None,
    ) -> int:
        """Allow bounded retry on explicit send failure; returns remaining retry count."""
        cid = str(conv_id or "").strip()
        s = str(sig or "waiting").strip() or "waiting"
        if not cid:
            return 0
        t_mono = float(now if now is not None else time.monotonic())
        key = (cid, s)
        with self._lock:
            used = self._retry_counts.get(key, 0) + 1
            self._retry_counts[key] = used
            if used >= max(1, int(max_retries)):
                self._notified_sig[cid] = s
                self._next_retry_at.pop(key, None)
                return 0
            self._next_retry_at[key] = t_mono + max(1.0, float(retry_backoff_sec))
            return max(0, int(max_retries) - used)

    def poll_once(
        self,
        *,
        now: float | None = None,
        wall_now: float | None = None,
        cfg: dict[str, Any] | None = None,
        live_convs: list[dict[str, Any]] | None = None,
        presence_snapshot: dict[str, Any] | None = None,
        auto_mark_notified: bool = True,
    ) -> list[dict[str, Any]]:
        """Run one poll cycle and return newly due waiting-for-user reminder payloads."""
        cur_cfg = cfg if isinstance(cfg, dict) else load_config()
        if (
            not cur_cfg.get("enabled", True)
            or not cur_cfg.get("wecom_bot_push_hooks", True)
            or not cur_cfg.get("waiting_reminder_enabled", True)
        ):
            return []

        delay_sec = max(5, min(600, int(cur_cfg.get("waiting_reminder_delay_sec", 15))))
        skip_sub = bool(cur_cfg.get("skip_subagent_hooks", True))
        t_mono = float(now if now is not None else time.monotonic())
        t_wall = float(wall_now if wall_now is not None else time.time())

        if live_convs is not None:
            convs = live_convs
        else:
            ok_ls, convs = list_live_conversations_checked(page_size=25)
            if not ok_ls:
                # Never mark initialized or wipe notified/waiting state during transient LS outage
                return []
        if not isinstance(convs, list):
            return []

        projects = load_antigravity_projects() if convs else {}
        active_waiting: dict[str, dict[str, Any]] = {}
        live_non_waiting_cids: set[str] = set()
        for c in convs:
            if not isinstance(c, dict):
                continue
            cid = str(c.get("id") or "").strip()
            if not cid:
                continue
            st = c.get("state") or {}
            if str(st.get("runState") or "").strip() != "RUN_STATE_WAITING_FOR_USER":
                live_non_waiting_cids.add(cid)
                continue
            meta = c.get("metadata") or {}
            if skip_sub and str(meta.get("parentConversationId") or "").strip():
                continue
            active_waiting[cid] = c

        # Capture presence snapshot ONCE per poll outside lock so away policy never spams Win32 syscalls
        eff_presence = presence_snapshot
        if eff_presence is None and active_waiting and bool(cur_cfg.get("push_only_when_away", False)):
            eff_presence = get_presence_snapshot()

        ready_candidates: list[tuple[str, dict[str, Any], str, float]] = []
        desktop_resolved_cids: list[str] = []
        with self._lock:
            first_boot = not self._initialized
            self._initialized = True

            # Clear state for conversations that left WAITING_FOR_USER so future waits re-trigger cleanly
            for stale_cid in [k for k in self._waiting_since if k not in active_waiting]:
                self._waiting_since.pop(stale_cid, None)
                self._waiting_sig.pop(stale_cid, None)
                if convs and stale_cid in live_non_waiting_cids:
                    desktop_resolved_cids.append(stale_cid)
            for stale_cid in [k for k in self._notified_sig if k not in active_waiting]:
                self._notified_sig.pop(stale_cid, None)
            for stale_key in [k for k in self._retry_counts if k[0] not in active_waiting]:
                self._retry_counts.pop(stale_key, None)
                self._next_retry_at.pop(stale_key, None)

            for cid, c in active_waiting.items():
                st = c.get("state") or {}
                update_time = str(st.get("updateTime") or "").strip()
                sig = update_time or "waiting"

                if first_boot:
                    upd_epoch = _parse_iso_epoch(update_time)
                    if upd_epoch is None or (t_wall - upd_epoch) > self._boot_stale_sec:
                        # Suppress ancient abandoned waiting conversations on app startup
                        self._notified_sig[cid] = sig
                        continue

                # Avoid double-push while our own PreToolUse approval or /ask card is open for this conv
                if self._has_active_gate(cid):
                    self._waiting_since[cid] = t_mono
                    self._waiting_sig[cid] = sig
                    continue

                if cid not in self._waiting_since or self._waiting_sig.get(cid) != sig:
                    self._waiting_since[cid] = t_mono
                    self._waiting_sig[cid] = sig

                if self._notified_sig.get(cid) == sig:
                    continue

                retry_at = self._next_retry_at.get((cid, sig), 0.0)
                if retry_at > 0.0 and t_mono < retry_at:
                    continue

                waited = t_mono - self._waiting_since[cid]
                if waited < delay_sec:
                    continue

                ready_candidates.append((cid, c, sig, waited))

        if desktop_resolved_cids and callable(self._on_desktop_resolved):
            for resolved_cid in desktop_resolved_cids:
                try:
                    self._on_desktop_resolved(resolved_cid)
                except Exception:
                    pass

        due_reminders: list[dict[str, Any]] = []
        for cid, c, sig, waited in ready_candidates:
            st = c.get("state") or {}
            meta = c.get("metadata") or {}
            ann = c.get("annotations") or {}

            route_info = get_conversation_route(cid)
            is_remote_origin = bool(route_info.get("source_chatid") or route_info.get("sender_userid"))
            away_res = evaluate_away_push_policy(
                cur_cfg,
                force_send=False,
                is_remote_origin=is_remote_origin,
                snapshot=eff_presence,
            )
            if not away_res["should_push"]:
                # Do NOT mark notified: if the user locks screen / walks away while still waiting, remind then!
                continue

            from plan4_mobile_settings import evaluate_dnd_policy

            dnd_res = evaluate_dnd_policy(
                cur_cfg,
                event={"event_name": "WaitingReminder"},
                is_urgent=True,
                now=t_wall,
            )
            if dnd_res.get("suppressed"):
                # Do NOT mark notified: if DND expires while still waiting, remind then without spamming during DND!
                continue

            pid = str(meta.get("projectId") or "").strip()
            pinfo = projects.get(pid) if pid else None
            existing = get_conversation_meta(cid) or {}
            ws_name = str(
                (pinfo or {}).get("name")
                or existing.get("project_name")
                or (UNASSIGNED_PROJECT_NAME if pid == "outside-of-project" else "")
            ).strip()
            ws_path = str((pinfo or {}).get("primary_path") or existing.get("workspace_path") or "").strip()
            raw_title = str(
                ann.get("title")
                or st.get("summary")
                or existing.get("title")
                or "未命名对话"
            ).strip()
            title = ((raw_title.splitlines() or ["未命名对话"])[0])[:80]

            record_conversation_meta(
                conv_id=cid,
                workspace_name=ws_name,
                workspace_path=ws_path,
                title=title,
                project_id=pid,
            )
            slot = assign_conv_slot(cid)

            waiting_choice: dict[str, Any] | None = None
            if bool(cur_cfg.get("ask_question_sync_enabled", False)) and not bool(
                cur_cfg.get("privacy_mode", False)
            ):
                try:
                    waiting_choice = extract_pending_waiting_choice(cid)
                except Exception:
                    waiting_choice = None

            if auto_mark_notified:
                with self._lock:
                    self._notified_sig[cid] = sig
            due_reminders.append(
                {
                    "event_name": "WaitingReminder",
                    "conversation_id": cid,
                    "short_conv_id": cid[:8],
                    "conv_slot": slot,
                    "waiting_sig": sig,
                    "project_id": pid,
                    "workspace_name": ws_name or "默认工作区",
                    "workspace_path": ws_path,
                    "conversation_title": title,
                    "status_label": "等待确认",
                    "run_state": "RUN_STATE_WAITING_FOR_USER",
                    "waiting_sec": int(max(delay_sec, round(waited))),
                    "waiting_choice": waiting_choice,
                    "is_remote_origin": is_remote_origin,
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                }
            )

        return due_reminders
