# Unofficial WeCom Push & Control Assistant for Antigravity（非官方企业微信推送与远程控制助手）

一个**独立的社区开源工具**，通过**企业微信智能机器人官方 WebSocket 长连接**，实现本机 Antigravity 任务进度静默推送与双向远程控制，附带 Windows 图形设置界面与原生系统托盘。

## 免责声明与非官方声明 / Disclaimer & Non-Affiliation

> [!IMPORTANT]
> 使用本软件前，请仔细阅读以下声明 / Please read the following notice carefully before using this software.

### 中文声明

1. **非官方项目与商标声明**：本项目为独立第三方社区开源项目，**与 Google、Antigravity、腾讯（Tencent）或企业微信（WeCom）无任何隶属、合作、授权、背书或赞助关系**。文中提及的所有产品名称、标识与商标均归其各自所有者所有，仅用于说明兼容性与互操作场景。
2. **按「原样」提供与免责条款**：本项目基于 [Apache License 2.0](LICENSE) 开源，按 **“AS IS”（原样）** 提供，不附带任何明示或暗示的担保。由于本工具支持远程触发本机任务与本地文件传输，**用户需自行承担因配置不当、凭据泄露、误操作指令、第三方接口变更或账号受限等产生的一切风险与后果**，作者及贡献者不对任何直接或间接损失承担责任。
3. **本地互操作说明**：桌面端实时控制特性仅与用户本机回环地址（`127.0.0.1`）上的本地服务进行交互，**不会绕过任何身份认证、配额限制或计费机制**；未来客户端版本升级可能导致接口变化，本项目不保证长期兼容（同时提供 `agy.exe` CLI 回退引擎）。
4. **合法用途与零遥测**：本工具仅限在您本人拥有或获得明确授权的设备上合法个人使用。所有配置、凭据与日志均严格保存在用户本机 `data/` 目录中，**零遥测、无任何作者侧服务器**。

### English Notice

1. **Non-Affiliation & Trademarks**: This is an independent third-party community open-source project. It is **NOT affiliated with, endorsed by, or sponsored by Google, Antigravity, Tencent, or WeCom (企业微信)**. All product names, logos, and trademarks belong to their respective owners and are used solely to describe interoperability.
2. **AS-IS & No Liability**: Licensed under the [Apache License 2.0](LICENSE) and provided **"AS IS"** without warranty of any kind. Because this tool enables remote task execution and local file transfer, **users assume ALL risks** arising from misconfiguration, leaked credentials, accidental commands, third-party API changes, or account restrictions.
3. **Local Interoperability Notice**: Desktop real-time features interact solely with the user's own local loopback (`127.0.0.1`) service without bypassing authentication, quotas, or billing. Compatibility with future client versions is not guaranteed (a CLI fallback via `agy.exe` is also supported).
4. **Lawful Use & Zero Telemetry**: Intended solely for lawful personal use on devices you own or are explicitly authorized to control. All configuration, credentials, and logs remain strictly on your local machine (`data/`), with **zero telemetry and no author-side servers**.

## 功能特点

- **企业微信智能机器人长连接（官方协议 · 支持主动推送 · 免公网 IP）**：
  - 直连官方 `wss://openws.work.weixin.qq.com`，无需公网 IP、无需域名、无回复令牌过期限制。
  - 支持静默主动推送（受企微会话激活与频控规则约束，单会话上限 30条/分钟、1000条/小时）、流式秒回「✅ 收到！」、**语音转文字直接操控**、**手机发图片/文件自动 AES-256-CBC 解密（多图连发防刷屏合并、支持一键「存到电脑/存到桌面」或「直存模式」直接落盘不触发 AI，也可按需喂给 Antigravity）**、**交互按钮卡片与原地刷新（`template_card` + `aibot_respond_update_msg`）**、自然中文多项目/多对话切换、**对话相关文件与项目目录卡片浏览/多选（选定对话后可点「选相关文件」或发「选文件/项目文件」，原地翻页/进子目录/勾选或打开多选复选框卡片，一键设为 `@文件` 对话上下文、立即 AI 分析或批量回传企微）**、一步对指定项目新建对话并提任务（默认跟随用户 Antigravity 客户端默认模型，可在桌面设置自由配置「可选模型列表」/`remote_model_presets`，或通过 `/model <模型ID>`、`/model default` 及卡片随时切换）、引用消息锁死原对话、以及直接回传对话关联文件（图片自动按内联图预览）。
  - 支持 **Windows 资源管理器右键「发送到 → 推送到企业微信」**：任意目录选中 1 个或多个图片、文件或文件夹（文件夹自动安全打包 ZIP）右键直发，助手未启动时自动静默拉起并等待企微上线，通过原生托盘气泡反馈进度与结果。
  - 支持 **项目专属机器人（方案 B · 多 Bot 单聊自动分流）**：保留主机器人作为总控兜底，可为高频主力项目绑定各自独立的企业微信智能机器人单聊窗口（免 `@`、保留语音/传图/卡片、无需重复配对），对话槽位与选中状态按机器人严格隔离，任务推送/高危审批/主动提问/主动发文件按「来源机器人 ＞ 项目专属机器人 ＞ 主机器人」精准分流。
  - 支持 **电脑离开 / 锁屏智能推送开关**：人在电脑前键鼠活跃时免打扰静默跳过本地 Hook，锁屏或空闲达到阈值后自动恢复推送（企微远程发起的任务默认始终回推）。
  - 支持 **「等待用户输入」主动提醒 + 可选 `PreToolUse` 高危操作远程审批（默认关闭，按需开启）**：任务进入 `RUN_STATE_WAITING_FOR_USER` 超过阈值自动提醒防空等；开启高危审批后，执行高危命令（如 `rm -rf`、`git push --force`、`reset --hard`、写敏感/工作区外文件等）时由 `PreToolUse` 钩子同步挂起并向企微推送卡片（**✅ 放行本次 / 🔓 本会话免审 / ⛔ 拒绝执行**），支持按钮点击与文字/语音兜底回复及「恢复审批」。
  - 支持 **Agent 主动「去企微问主人」（`/ask` + `ask_wecom.py` + `wecom-ask-user` Skill）**：无人值守长任务遇到方案分叉时，Agent 可通过认证的本地 `/ask` 阻塞端点向企微发送带选项按钮的提问卡片，等待用户在手机上点选或语音/文字回复后将答案直接返给 Agent 继续执行。
  - 支持 **`ask_question` 选择同步与「待我处理」中心**：可选通过 `PreToolUse` 实时拦截桌面端 `ask_question` 选择题（单选按钮卡 / 多选复选框卡 / 多题连续提问）并原地回传作答结果，同时配合 `RUN_STATE_WAITING_FOR_USER` 兜底巡检自动同步未回答选择题与计划确认（`RequestFeedback`），并支持发送「待处理」统一汇总跨会话的高危审批、主动提问与选择项，原地处理并自动联动锁卡。
  - 支持 **前后台任务分工、三级推送模式与进度清单 / 五态回执**：支持 `/bg` / `/fg` 或卡片按钮将长任务转入后台静默执行并追踪实时步骤进度清单；提供 **极简 / 标准 / 详细** 三级推送模式（支持全局、群聊及会话/项目/机器人/对话多级覆盖）与断线补发五态回执追踪。
  - 支持 **实时查询账户「额度剩余」**：在企业微信发送 **`额度剩余`**（或 `剩余额度` / `查额度` / `/quota` / `/usage`），即通过本机 `agy.exe usage --json` 静默查询各模型组的周额度、5 小时额度及本地重置倒计时，并以进度条摘要与可一键「刷新额度」的交互卡片回复（支持任务执行中锁外并发查询及远控暂停只读模式）。
  - 可在企业微信 App 或个人微信「企业微信微工作台」直接收发，零弹窗、不抢键鼠焦点。
- **全局自动触发**：通过 `%USERPROFILE%\.gemini\config\hooks.json` 的 `Stop`（任务完成/停止/出错）与可选 `PreToolUse`（高危操作远程审批，默认关闭）、`SessionStart` 钩子全局生效，覆盖所有 Antigravity 对话和项目。
- **自由可选模型（无硬编码模型代号）**：默认跟随用户 Antigravity 客户端默认模型；用户可在桌面端设置自由配置自己的 **「可选模型列表」**（对应配置项 `remote_model_presets`），也可随时在企业微信发送 `/model <模型ID>` 切换任意模型，或发送 `/model default` 恢复默认。
- **Antigravity 桌面端 / CLI 双引擎**：默认联动本机 Antigravity 桌面端 `ConversationService` 实时执行，桌面端关闭时可自动回退至 `agy.exe`。
- **本地安全与可靠性加固**：本地 HTTP Bridge 采用随机共享令牌 `X-Bridge-Token` 鉴权并拦截跨站请求；文件回传默认限定在当前项目与对话产物目录内并屏蔽敏感凭证文件；支持自动日志轮转、跨进程原子写入与托盘重启自恢复（详见 [SECURITY.md](SECURITY.md)）。

## 运行环境与依赖

- Windows 10 / 11 + Python 3.10+
- 安装依赖：
  ```bash
  pip install -r requirements.txt
  ```

## 快速开始

1. 双击运行 **`启动推送助手.vbs`**（无黑框，自动驻留系统托盘；排查问题可双击 `启动推送助手.bat`）。
2. 在 **「Hook 与系统」** 页点击 **「一键安装 / 修复全局 Hook」**，将 `Stop` 与 `SessionStart` 钩子接入 `%USERPROFILE%\.gemini\config\hooks.json`。
3. 在 **「企业微信控制」** 页填入企业微信智能机器人的 **BotID** 与 **Secret**，点击 **「启动企业微信长连接」**。
4. 首次使用时软件默认处于 **「仅配对模式」**（白名单为空时禁止远程执行与传文件）。在企业微信给机器人发一句 **「配对」** 后，回到电脑端核对 UserID 与会话目标，点击 **「确认授权并绑定目标」** 锁定白名单与默认收件人。
5. 点击顶部 **「一键自检」** 检查 Hook、本地监听、托盘、企业微信连接与白名单状态，再点击 **「测试发送」**（或底部 **「抓取最近对话并发送」**）验证推送链路。

> 说明：桌面端 `desktop` 引擎的「续聊」会在 Antigravity 客户端中新建一条携带最近 1 轮精简摘要与原对话日志/产物路径（支持按需深读与多跳回溯）的续聊对话；「中止后台 CLI 任务」仅对 `cli` 引擎生效。推送与远程控制拥有各自独立的暂停开关，并支持隐私模式、固定对话编号、附件发送确认及断线补发中心。

## 打包为独立 Windows EXE（可选）

如需构建无需本地 Python 环境的单文件 `Antigravity推送助手.exe`：

```bash
pip install -r requirements.txt pyinstaller
python build_exe.py
```

构建完成后将在 `dist/`（及项目根目录，可通过 `--no-copy-root` 关闭）生成 `Antigravity推送助手.exe`，内置 GUI 托盘主程序以及 `--hook-dispatch`、`--send-file`、`--ask-wecom` 命令行子入口，首次运行时自动将 `data/` 创建在 EXE 同级目录。

## 文件说明

| 文件 | 用途 |
| :--- | :--- |
| `app.py` | 桌面设置界面、本地 HTTP 接收服务 (`127.0.0.1:18765`，含 `/notify`、`/pretool`、`/ask`、`/send_file`、`/notify_balloon`) 与系统托盘主程序 |
| `interactive_gate.py` | `PreToolUse` 高危操作分级规则引擎、远程审批/主动提问阻塞调度器及 `RUN_STATE_WAITING_FOR_USER` 轻巡检 |
| `ask_wecom.py` | 供 AI Agent 主动向企业微信发问并阻塞等待回复的 CLI 工具（配套 `skills/wecom-ask-user/SKILL.md`） |
| `send_file.py` | 命令行与右键「发送到」主动推送本地文件/文件夹到企业微信（支持多文件、文件夹自动打包 ZIP、自动图文识别、自动拉起与气泡反馈） |
| `sendto_wecom.vbs` | Windows 资源管理器右键「发送到 → 推送到企业微信」无黑框 Unicode 启动器 |
| `wecom_bot.py` | 企业微信智能机器人官方 WebSocket 长连接双向客户端与多机器人连接池 `WeComBotPool`（支持主动推送、流式回复、交互卡片、语音与双向传文件） |
| `project_bot_ui.py` | 项目专属机器人出站路由（`resolve_notification_route`）与桌面管理面板/弹窗 |
| `wecom_cards.py` | 企业微信交互模板卡片构造、动作键编解码与原地更新帧生成 |
| `wecom_crypto.py` | 零依赖 Windows CNG AES-256-CBC 媒体下载解密与安全落盘模块 |
| `plan1_smart_push.py` | 单气泡卡片推送、智能自适应快捷按钮与正文精简引擎 |
| `plan2_advanced_cards.py` | 高级交互卡片（多文件复选框、多下拉任务表单与锁卡更新） |
| `plan3_progress_dashboard.py` | 运行中任务进度看板与流式状态刷新 |
| `plan4_mobile_settings.py` | 企业微信移动端设置中心与免打扰（DND）控制 |
| `plan8_coalesce_feedback.py` | 短窗突发推送防轰炸聚合与卡片反馈/重做闭环 |
| `push_modes.py` | 三级推送模式（极简 / 标准 / 详细）策略解析、全局/群聊及细粒度覆盖（会话/项目/机器人/对话）与文案格式化 |
| `system_presence.py` | Windows 锁屏与键鼠空闲时长检测及离开自动推送策略评估 |
| `agy_controller.py` | 自然中文多项目/多对话远程控制器（联动桌面 `ConversationService` 与 `agy.exe`） |
| `hook_dispatch.py` | Antigravity 全局 Hook 入口，将事件实时转发至运行中的推送助手 |
| `bridge_client.py` | 本地 HTTP Bridge 代理隔离客户端（强制 `127.0.0.1` 与 `X-Bridge-Token`） |
| `net_utils.py` | 网络安全校验、SSRF 防护、日志脱敏与 UTF-8/UTF-16 边界安全截断 |
| `path_security.py` | Windows 路径规范化、路径穿越拦截、敏感凭证黑名单与 Known Folder 解析 |
| `win_security.py` | Windows DPAPI 凭据加密、NTFS ACL 加固、跨进程命名互斥锁与 Job Object 进程树清理 |
| `transcript_parser.py` | 解析 Antigravity `transcript.jsonl` / `transcript_full.jsonl` 提取任务描述、最新回复与关联文件 |
| `tray_icon.py` | 纯 Win32 `Shell_NotifyIconW` 原生系统托盘图标与右键菜单 |
| `ui_theme.py` | Windows DPI 感知现代 Fluent 风格 Tkinter 主题与组件库 |
| `config_store.py` | 配置、历史记录、会话槽位、图标与全局 `hooks.json` 读写 |
| `exe_entry.py` | 独立 EXE 单文件统一入口（自动分发 GUI 托盘与 `--hook-dispatch` / `--send-file` / `--ask-wecom` 子命令） |
| `build_exe.py` / `Antigravity推送助手.spec` | PyInstaller 单文件 Windows EXE 构建脚本与打包规范 |
| `启动推送助手.vbs` / `启动推送助手.bat` | 静默无黑框启动脚本与控制台调试启动脚本 |

## 开源协议 / License

- 本项目基于 **[Apache License 2.0](LICENSE)** 开源发布。
- 安全架构说明、默认防护策略与漏洞报告方式请参阅 **[SECURITY.md](SECURITY.md)**。
