---
name: wecom-ask-user
description: >-
  Actively ask the user a decision question or request clarification on their WeCom (企业微信)
  with optional one-tap interactive card buttons, blocking until the user taps an option or
  replies with text/voice. Use during unattended/long-running tasks when facing a key decision
  fork while the user may be away from the PC, or whenever the user explicitly asks to be asked
  via WeCom (e.g. "去企微问我", "发企业微信卡片让我选", "不在电脑前时在企微问我").
---

# Ask the User on WeCom (via Antigravity推送助手)

Send a question (with optional one-tap choice buttons) directly to the user's WeCom (企业微信) through the running local push assistant's authenticated `POST /ask` HTTP bridge (`127.0.0.1:18765`), and block until the user clicks a button or replies via text/voice.

> **Important**: Always call `<APP_DIR>\ask_wecom.py` — never spawn a second WeCom WebSocket client with the same `BotID`.

## When to Use

- You are running a long or remotely initiated task and reach a genuine architectural/destructive fork where guessing could waste work or cause risk.
- The user explicitly asks you to check with them on WeCom (`去企微问我`, `在企微发卡片确认`).
- Do **not** spam `/ask` for trivial details you can resolve safely from the codebase.

## Command Usage

Run in PowerShell with `run_command` (set `WaitMsBeforeAsync: 10000` and `NotificationTimeoutSeconds` matching `--timeout` so you are woken up cleanly while waiting):

```powershell
# Multiple-choice question (renders one-tap WeCom card + allows free-form text/voice reply)
python "<APP_DIR>\ask_wecom.py" "发现两套数据库迁移方案，请选择要执行的方案：" `
  --title "数据库迁移决策" `
  --context "单测已全部通过，准备执行 schema 变更" `
  -o "方案A：原地迁移（停机约30秒）" `
  -o "方案B：双写平滑迁移（耗时更长）" `
  -o "先暂缓，等你回来确认" `
  --timeout 300 --json

# Open-ended question (user replies directly with text or voice on WeCom)
python "<APP_DIR>\ask_wecom.py" "测试环境域名和账号密码需要指向哪一套？请直接回复文字或语音。" `
  --title "补充测试环境信息" `
  --timeout 300 --json

# Multi-select question (renders a WeCom checkbox vote card; user can also reply e.g. 1,3)
python "<APP_DIR>\ask_wecom.py" "本次发布需要启用哪些检查项？" --title "发布前勾选" -o "单测回归" -o "类型检查" -o "构建校验" --multi-select --timeout 300 --json
```

### Flags

- `question`: Question text shown to the user.
- `--title`: Optional short card header (default: `Agent 向你提问`).
- `--context` / `-c`: Optional brief context summary to help the user decide quickly.
- `--option` / `-o`: Repeatable choice option (recommended 2–5 options; full text is shown in Markdown and returned verbatim when tapped).
- `--options-json`: Alternative JSON array of option strings.
- `--no-free-text`: Require the user to pick one of the listed options (reject arbitrary free text).
- `--multi-select`: Enable multi-select mode (renders a checkbox vote card and accepts multi-index replies like `1,3`; requires at least 2 `--option` items).
- `--timeout` / `-t`: Timeout in seconds (`15`–`1800`, default from config `300`).
- `--chatid`: Optional target override (defaults to originating conversation chat or bound WeCom recipient).
- `--conv-id`: Optional Antigravity conversation ID (routes back to the originating chat and prevents duplicate waiting-for-user alerts).
- `--workspace`: Optional project name label (defaults to current working directory name).
- `--workspace-path`: Optional project workspace directory path for accurate project-bot routing (defaults to current working directory unless an explicit different `--workspace` is specified).
- `--bot-id`: Optional WeCom bot ID override (targets a specific project bot or primary bot).
- `--auto-start`: Automatically launch the local push assistant in the background and wait for the target WeCom bot to come online if the bridge is not running.
- `--json`: Outputs structured JSON with `ok`, `status` (`answered` | `cancelled` | `timeout` | `error`), `answer`, `selected_index`, `selected_indices`, `multi_select`, `reply_mode`, `responder_userid`, `elapsed_sec`, or `error`.

## Exit Codes

- `0`: User answered (`ok: true`, use `answer` and optional `selected_index` to continue).
- `1`: Cancelled by user (`status: "cancelled"`), bridge offline, or error.
- `2`: Timed out waiting for user reply (`status: "timeout"`). Pause safely or fall back conservatively; never assume approval on timeout.
- `3`: Invalid CLI arguments.

## Troubleshooting

1. **Connection refused (`127.0.0.1:18765`)**: The push assistant is not running; ask the user to start `<APP_DIR>\启动推送助手.vbs` or pass `--auto-start`.
2. **HTTP 403 (`电脑端已关闭 Agent 主动提问`)**: The user disabled `/ask` in push assistant settings — fall back to normal `ask_question` / waiting in Antigravity.
3. **HTTP 503 (`企业微信智能机器人长连接未在线`)**: WeCom WebSocket is disconnected; fall back to normal local interaction.
