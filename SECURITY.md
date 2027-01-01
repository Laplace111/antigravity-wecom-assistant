# 安全政策 / Security Policy

本文件说明 **Unofficial WeCom Push & Control Assistant for Antigravity** 的安全架构、默认防护策略、用户安全责任及漏洞披露方式。

---

## 1. 架构与纯本地保证

- **严格本地回环监听**：内置本地 HTTP Bridge 仅绑定 `127.0.0.1`（不监听局域网或公网接口），外部网络无法直接访问本地接收端点。
- **令牌鉴权与跨站拦截**：所有本地 Bridge 请求均强制校验随机生成的共享令牌 `X-Bridge-Token`，并拦截来自浏览器的跨站请求（Cross-Origin / CORS 防护），防止恶意网页通过本地端口探测或 CSRF 触发操作。
- **零遥测与无作者服务器**：本软件不收集任何使用遥测、崩溃上报或分析数据，也不会将您的配置、消息、代码或文件发送到任何作者维护的服务器；唯一对外通信为由您自行配置的企业微信官方 WebSocket 接口（`wss://openws.work.weixin.qq.com`）。

## 2. 凭据与访问控制保护

- **默认「仅配对模式」**：首次运行时白名单为空，软件默认拒绝所有远程任务执行与文件传输请求，必须由本机用户在桌面端人工核对 UserID 并确认授权后才会解锁。
- **凭据加密与目录 ACL 加固**：企业微信机器人 Secret、Bridge 令牌等敏感数据采用 Windows DPAPI（当前用户作用域）加密保护，并对运行目录及敏感文件施加最小权限 ACL，降低同机其他账户读取风险。
- **路径穿越与敏感文件拦截**：文件回传与下载均实施严格的路径规范化与边界校验，拦截目录穿越（`..`）、符号链接越界以及常见敏感凭证文件（如私钥、`.env`、凭据库、Token 文件等）。
- **保守安全默认值**：
  - `remote_skip_permissions: false` — 默认不跳过客户端权限确认；
  - `file_send_allow_outside_workspace: false` — 默认禁止回传当前工作区与对话产物目录之外的文件；
  - `pretool_approval_enabled: false` — 高危工具远程审批钩子默认关闭，仅在用户充分了解影响后按需启用。

## 3. 用户安全责任

由于本工具赋予企业微信端远程触发本地任务与传输文件的能力，请务必遵守以下安全实践：

1. **严禁提交 `data/` 目录**：`data/` 目录存放本地配置、加密凭据、令牌、日志与运行状态，切勿上传到 Git 仓库、公开网盘或分享给他人。
2. **妥善保管 Bot Secret 与白名单**：不要在截图、工单或聊天记录中泄露企业微信智能机器人的 BotID/Secret 或 `X-Bridge-Token`；若怀疑泄露，请立即在企业微信管理后台重置 Secret 并重新生成本地令牌。
3. **审慎评估高风险远程操作**：开启放宽权限、允许工作区外传文件或远程执行高危命令前，请确认当前机器人白名单仅包含您本人可信账号，并在批准操作前仔细核对命令内容与影响范围。
4. **仅限合法授权设备使用**：请仅在您本人拥有或获得明确授权的设备上部署和使用本工具。

## 4. 漏洞报告流程

如果您发现了本项目的安全漏洞或潜在风险，**请勿通过公开的 GitHub Issues、Discussions 或 Pull Requests 披露细节**。

- 请使用本仓库的 **GitHub Private Vulnerability Reporting（Security → Advisories → Report a vulnerability）** 私密提交漏洞报告。
- 提交报告时，请提供：
  - 受影响的组件/文件与复现步骤；
  - 潜在影响范围与可能的修复建议；
  - **切勿在报告中附带真实的企业微信 Secret、BotID、个人 UserID、本地令牌、隐私路径或完整原始日志**（请先彻底脱敏）。

---

## English Summary

- **Local-Only Architecture**: The embedded HTTP bridge binds strictly to `127.0.0.1`, enforces a randomly generated `X-Bridge-Token` header, and blocks cross-origin browser requests. The project includes **zero telemetry** and never communicates with any author-hosted server; the only outbound connection is to the official WeCom WebSocket endpoint configured by the user.
- **Credential & Access Protection**: Ships in **pair-only mode** by default (an empty allowlist denies all remote execution and file transfer). Sensitive credentials are protected via **Windows DPAPI** with hardened filesystem ACLs. File operations enforce path-traversal checks and sensitive-file blocklists, alongside conservative defaults (`remote_skip_permissions: false`, `file_send_allow_outside_workspace: false`, `pretool_approval_enabled: false`).
- **User Responsibilities**: Never commit the local `data/` directory, safeguard your WeCom Bot Secret and allowlist, and carefully review any high-risk remote actions before approving or enabling permissive options.
- **Reporting a Vulnerability**: Please report security issues privately through **GitHub Private Vulnerability Reporting / Security Advisories** rather than opening a public Issue, and redact all real credentials, tokens, or personal logs before submitting.
