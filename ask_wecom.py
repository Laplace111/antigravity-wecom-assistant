"""CLI utility allowing AI Agents to ask the user a question via WeCom and wait for the answer."""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

APP_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
if not getattr(sys, "frozen", False) and str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from bridge_client import MAX_BRIDGE_RESPONSE_BYTES  # noqa: E402
from config_store import (  # noqa: E402
    get_launcher_display_path,
    get_or_create_bridge_token,
    load_config,
    sanitize_utf8_text,
)
from net_utils import urlopen_loopback  # noqa: E402
from send_file import ensure_assistant_running_and_online  # noqa: E402


def _ensure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def ask_user_via_bridge(
    question: str,
    *,
    title: str = "",
    context: str = "",
    options: list[str] | None = None,
    allow_free_text: bool = True,
    multi_select: bool = False,
    timeout_sec: int = 300,
    chatid: str = "",
    conversation_id: str = "",
    workspace_name: str = "",
    workspace_path: str = "",
    bot_id: str = "",
    port: int | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Send a blocking /ask request to the running Antigravity推送助手 local HTTP bridge."""
    clean_q = str(question or "").strip()
    if not clean_q:
        return False, {"ok": False, "status": "error", "error": "问题内容不能为空"}

    cfg = load_config()
    target_port = int(port if port is not None else cfg.get("server_port", 18765))
    token = get_or_create_bridge_token()
    clamped_timeout = max(15, min(1800, int(timeout_sec)))

    payload: dict[str, Any] = {
        "question": clean_q,
        "allow_free_text": bool(allow_free_text),
        "timeout_sec": clamped_timeout,
    }
    if multi_select:
        payload["multi_select"] = True
    if str(title or "").strip():
        payload["title"] = str(title).strip()
    if str(context or "").strip():
        payload["context"] = str(context).strip()
    clean_opts = [str(o).strip() for o in (options or []) if str(o or "").strip()]
    if clean_opts:
        payload["options"] = clean_opts
    if str(chatid or "").strip():
        payload["chatid"] = str(chatid).strip()
    if str(conversation_id or "").strip():
        payload["conversation_id"] = str(conversation_id).strip()
    if str(workspace_name or "").strip():
        payload["workspace_name"] = str(workspace_name).strip()
    if str(workspace_path or "").strip():
        payload["workspace_path"] = str(workspace_path).strip()
    if str(bot_id or "").strip():
        payload["bot_id"] = str(bot_id).strip()

    body = sanitize_utf8_text(json.dumps(payload, ensure_ascii=False)).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{target_port}/ask",
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "X-Bridge-Token": token,
        },
    )
    try:
        with urlopen_loopback(req, timeout=clamped_timeout + 15) as resp:
            raw = resp.read(MAX_BRIDGE_RESPONSE_BYTES).decode("utf-8", errors="replace")
            data = json.loads(raw) if raw.strip() else {"ok": False, "status": "error"}
            if not isinstance(data, dict):
                data = {"ok": False, "status": "error", "error": str(data)}
            return bool(data.get("ok")), data
    except urllib.error.HTTPError as exc:
        err_raw = ""
        try:
            err_raw = exc.read(65536).decode("utf-8", errors="replace")
        except Exception:
            pass
        finally:
            try:
                exc.close()
            except Exception:
                pass
        parsed: dict[str, Any] = {}
        if err_raw.strip():
            try:
                obj = json.loads(err_raw)
                if isinstance(obj, dict):
                    parsed = obj
            except json.JSONDecodeError:
                pass
        msg = str(parsed.get("error") or parsed.get("detail") or f"HTTP {exc.code}: {exc.reason}")
        if exc.code == 404 and not parsed.get("error"):
            launcher_hint = Path(get_launcher_display_path()).name
            msg = f"运行中的推送助手尚未加载 /ask 接口，请重启「{launcher_hint}」后再试。"
        parsed.setdefault("ok", False)
        parsed.setdefault("status", "timeout" if exc.code == 408 else "error")
        parsed["error"] = msg
        parsed["http_status"] = exc.code
        return False, parsed
    except urllib.error.URLError as exc:
        if isinstance(getattr(exc, "reason", None), TimeoutError):
            return False, {
                "ok": False,
                "status": "timeout",
                "error": f"等待企业微信回复超时（{clamped_timeout} 秒）",
            }
        return False, {
            "ok": False,
            "status": "error",
            "error": (
                f"无法连接推送助手本地服务 (127.0.0.1:{target_port})：{exc.reason}。"
                f"请先启动推送助手（{get_launcher_display_path()}）。"
            ),
        }
    except TimeoutError:
        return False, {
            "ok": False,
            "status": "timeout",
            "error": f"等待企业微信回复超时（{clamped_timeout} 秒）",
        }
    except Exception as exc:
        return False, {"ok": False, "status": "error", "error": f"提问请求异常：{exc}"}


class _AskArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that exits with code 3 on invalid CLI flags (never collides with exit code 2 = timeout)."""

    def __init__(self, *args: Any, raw_argv: list[str] | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._raw_argv: list[str] = list(raw_argv) if raw_argv is not None else []

    def error(self, message: str) -> None:
        as_json = "--json" in self._raw_argv
        if as_json:
            print(
                json.dumps(
                    {"ok": False, "status": "error", "error": f"参数错误：{message}"},
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            self.print_usage(sys.stderr)
            print(f"❌ 参数错误：{message}", file=sys.stderr)
        self.exit(3)


def build_arg_parser(raw_argv: list[str] | None = None) -> argparse.ArgumentParser:
    parser = _AskArgumentParser(
        description="通过运行中的 Antigravity 推送助手向企业微信发起交互式提问并阻塞等待用户回复。",
        raw_argv=raw_argv,
    )
    parser.add_argument(
        "question",
        help="要向用户提问的问题正文（支持简洁中文或英文说明）",
    )
    parser.add_argument(
        "--title",
        default="",
        help="可选：卡片短标题（默认「Agent 向你提问」）",
    )
    parser.add_argument(
        "-c",
        "--context",
        default="",
        help="可选：背景上下文摘要，帮助用户快速决策",
    )
    parser.add_argument(
        "-o",
        "--option",
        action="append",
        dest="options",
        default=[],
        help="可选：添加一个快捷选项按钮（可重复多次，建议 2~5 个）",
    )
    parser.add_argument(
        "--options-json",
        dest="options_json",
        default="",
        help="可选：以 JSON 字符串数组形式传入选项列表（如 '[\"方案A\",\"方案B\"]'）",
    )
    parser.add_argument(
        "--no-free-text",
        action="store_true",
        dest="no_free_text",
        help="仅允许从给定选项中选择，不允许自由文字/语音回答",
    )
    parser.add_argument(
        "--multi-select",
        action="store_true",
        dest="multi_select",
        help="启用多选模式（渲染复选框投票卡片，至少需要提供 2 个 --option 选项）",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=int,
        default=None,
        help="等待用户回复超时秒数（15~1800，默认读取 config 中的 wecom_ask_default_timeout_sec）",
    )
    parser.add_argument(
        "--chatid",
        default="",
        help="可选：覆盖接收人 UserID 或群聊 ChatID",
    )
    parser.add_argument(
        "--conv-id",
        dest="conv_id",
        default="",
        help="可选：当前 Antigravity 对话 ID（用于路由与防重复提醒）",
    )
    parser.add_argument(
        "--workspace",
        default="",
        help="可选：当前项目名称（留空自动取当前目录名）",
    )
    parser.add_argument(
        "--workspace-path",
        dest="workspace_path",
        default="",
        help="可选：当前项目工作目录路径（用于精准匹配项目专属机器人；跨项目指定 --workspace 且未传本参数时不再附带无关当前目录）",
    )
    parser.add_argument(
        "--bot-id",
        dest="bot_id",
        default="",
        help="可选：显式指定提问使用的企业微信机器人 BotID",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="可选：覆盖本地监听端口",
    )
    parser.add_argument(
        "--auto-start",
        action="store_true",
        dest="auto_start",
        help="若推送助手未运行，尝试静默启动并等待企业微信上线",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="以结构化 JSON 输出结果（推荐 AI Agent 使用）",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_stdio()
    eff_argv = list(sys.argv[1:] if argv is None else argv)
    args = build_arg_parser(raw_argv=eff_argv).parse_args(eff_argv)

    options: list[str] = [str(x).strip() for x in (args.options or []) if str(x or "").strip()]
    if args.options_json:
        try:
            parsed_opts = json.loads(args.options_json)
            if not isinstance(parsed_opts, list):
                raise ValueError("--options-json 必须是 JSON 字符串数组")
            options.extend(str(x).strip() for x in parsed_opts if str(x or "").strip())
        except Exception as exc:
            err = {"ok": False, "status": "error", "error": f"解析 --options-json 失败：{exc}"}
            if args.as_json:
                print(json.dumps(err, ensure_ascii=False, indent=2))
            else:
                print(f"❌ {err['error']}", file=sys.stderr)
            return 3

    if args.no_free_text and not options:
        err = {"ok": False, "status": "error", "error": "使用 --no-free-text 时必须至少提供一个 --option 选项"}
        if args.as_json:
            print(json.dumps(err, ensure_ascii=False, indent=2))
        else:
            print(f"❌ {err['error']}", file=sys.stderr)
        return 3

    if args.multi_select and len(options) < 2:
        err = {"ok": False, "status": "error", "error": "使用 --multi-select 时至少需要提供 2 个 --option 选项"}
        if args.as_json:
            print(json.dumps(err, ensure_ascii=False, indent=2))
        else:
            print(f"❌ {err['error']}", file=sys.stderr)
        return 3

    cfg = load_config()
    target_port = int(args.port if args.port is not None else cfg.get("server_port", 18765))
    timeout_sec = int(args.timeout if args.timeout is not None else cfg.get("wecom_ask_default_timeout_sec", 300))

    if args.auto_start:
        ok_ready, err_ready = ensure_assistant_running_and_online(
            target_port,
            target_bot_id=args.bot_id,
        )
        if not ok_ready:
            err = {"ok": False, "status": "error", "error": err_ready}
            if args.as_json:
                print(json.dumps(err, ensure_ascii=False, indent=2))
            else:
                print(f"❌ {err_ready}", file=sys.stderr)
            return 1

    conv_id = str(args.conv_id or os.environ.get("ANTIGRAVITY_CONVERSATION_ID") or "").strip()
    raw_ws_name = str(args.workspace or "").strip()
    raw_ws_path = str(args.workspace_path or "").strip()
    cwd = Path.cwd()
    if raw_ws_path:
        workspace_path = raw_ws_path
        workspace = raw_ws_name or Path(raw_ws_path).name or cwd.name
    elif raw_ws_name:
        workspace = raw_ws_name
        workspace_path = str(cwd) if cwd.name.lower() == raw_ws_name.lower() else ""
    else:
        workspace = cwd.name
        workspace_path = str(cwd)

    ok, res = ask_user_via_bridge(
        args.question,
        title=args.title,
        context=args.context,
        options=options,
        allow_free_text=not args.no_free_text,
        multi_select=bool(args.multi_select),
        timeout_sec=timeout_sec,
        chatid=args.chatid,
        conversation_id=conv_id,
        workspace_name=workspace,
        workspace_path=workspace_path,
        bot_id=args.bot_id,
        port=target_port,
    )

    if args.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        if ok:
            raw_indices = res.get("selected_indices")
            indices = (
                [i for i in raw_indices if isinstance(i, int) and not isinstance(i, bool)]
                if isinstance(raw_indices, list)
                else []
            )
            idx = res.get("selected_index")
            if len(indices) > 1:
                prefix = f"[选项 {','.join(str(i) for i in indices)}] "
            elif idx:
                prefix = f"[选项 {idx}] "
            elif len(indices) == 1:
                prefix = f"[选项 {indices[0]}] "
            else:
                prefix = ""
            print(f"✅ 用户回复：{prefix}{res.get('answer', '')}")
        else:
            print(f"❌ {res.get('error') or res.get('status') or '提问失败'}", file=sys.stderr)

    if ok:
        return 0
    if res.get("status") == "timeout":
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
